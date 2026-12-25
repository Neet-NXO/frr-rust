//! Packets of RFC 7868, with the "classic" route entries for IPv4.

use proto_rt::auth::{equal, md5, Algo};
use proto_rt::wire::{checksum, Malformed, Parse, Rd, Wr};
use module_api::handover::bytes;
use rib_api::Prefix;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::net::Ipv4Addr;

pub const PROTOCOL: u8 = 88;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 10);
/// A delay or distance that means "unreachable".
pub const INFINITY: u32 = u32::MAX;
const HEADER: usize = 20;
const VERSION: u8 = 2;
/// What we say about ourselves: version of the software, and of the route entries.
pub const SOFTWARE: [u8; 4] = [1, 0, 1, 2];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Op {
    Update = 1,
    Request = 2,
    Query = 3,
    Reply = 4,
    Hello = 5,
    Probe = 7,
    SiaQuery = 10,
    SiaReply = 11,
}

impl Op {
    fn parse(b: u8) -> Option<Op> {
        use Op::*;
        [Update, Request, Query, Reply, Hello, Probe, SiaQuery, SiaReply].into_iter().find(|o| *o as u8 == b)
    }
}

pub mod flag {
    /// The first packet to a new neighbor.
    pub const INIT: u32 = 1;
    /// Only for those that a hello has told to expect it.
    pub const CONDITIONAL: u32 = 2;
    /// All routes follow; what is not among them is gone.
    pub const RESTART: u32 = 4;
    pub const END_OF_TABLE: u32 = 8;
}

mod tlv {
    pub const PARAMETERS: u16 = 1;
    pub const AUTHENTICATION: u16 = 2;
    pub const SEQUENCE: u16 = 3;
    pub const SOFTWARE: u16 = 4;
    pub const NEXT_MULTICAST: u16 = 5;
    pub const TERMINATION: u16 = 7;
    pub const INTERNAL: u16 = 0x0102;
    pub const EXTERNAL: u16 = 0x0103;
}

/// Flags of a route.
pub const ROUTE_ACTIVE: u8 = 4;

/// K1 to K6. All 255: goodbye.
pub type Weights = [u8; 6];

/// The components of a distance. Delay and bandwidth are scaled as on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metric {
    /// 256 for each 10 microseconds.
    pub delay: u32,
    /// 256 * 10^7 / (kbit/s).
    pub bandwidth: u32,
    pub mtu: u32,
    pub hops: u8,
    pub reliability: u8,
    pub load: u8,
}

impl Metric {
    pub const UNREACHABLE: Metric = Metric { delay: INFINITY, bandwidth: 0, mtu: 0, hops: 0, reliability: 0, load: 0 };

    /// Bandwidth in kbit/s, delay in tens of microseconds.
    pub fn new(bandwidth: u32, delay: u32, reliability: u8, load: u8, mtu: u32) -> Metric {
        Metric { delay: delay.max(1).saturating_mul(256).min(INFINITY - 1), bandwidth: scaled(bandwidth), mtu, hops: 0, reliability, load }
    }
    pub fn is_reachable(&self) -> bool {
        self.delay != INFINITY
    }
    /// This, seen over an interface.
    pub fn over(&self, i: &Metric) -> Metric {
        if !self.is_reachable() || !i.is_reachable() {
            return Metric::UNREACHABLE;
        }
        Metric {
            delay: self.delay.saturating_add(i.delay).min(INFINITY - 1),
            bandwidth: self.bandwidth.max(i.bandwidth),
            mtu: self.mtu.min(i.mtu),
            hops: self.hops.saturating_add(1),
            reliability: self.reliability.min(i.reliability),
            load: self.load.max(i.load),
        }
    }
    pub fn distance(&self, k: &Weights) -> u32 {
        if !self.is_reachable() {
            return INFINITY;
        }
        let k = k.map(u64::from);
        let bw = self.bandwidth as u64;
        let mut d = k[0] * bw + k[1] * bw / (256 - self.load as u64) + k[2] * self.delay as u64;
        if k[4] != 0 {
            d = d * k[4] / (self.reliability as u64 + k[3]).max(1);
        }
        d.min(INFINITY as u64 - 1) as u32
    }
}

fn scaled(bandwidth: u32) -> u32 {
    (2_560_000_000 / bandwidth.max(1) as u64).max(1) as u32
}

/// Where a route from outside of EIGRP comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct External {
    pub router: Ipv4Addr,
    pub asn: u32,
    pub tag: u32,
    pub metric: u32,
    /// As numbered by EIGRP.
    pub proto: u8,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub prefix: Prefix,
    /// Unspecified: the sender.
    pub nexthop: Ipv4Addr,
    pub metric: Metric,
    pub tag: u8,
    pub flags: u8,
    pub external: Option<External>,
}

impl Route {
    /// Largest size on the wire.
    pub const SIZE: usize = 25 + 24 + 4;

    fn write(&self, o: &mut Vec<u8>) {
        let start = o.len();
        o.p16(if self.external.is_some() { tlv::EXTERNAL } else { tlv::INTERNAL }).p16(0).bytes(&self.nexthop.octets());
        if let Some(e) = &self.external {
            o.bytes(&e.router.octets()).p32(e.asn).p32(e.tag).p32(e.metric).p16(0).p8(e.proto).p8(e.flags);
        }
        let m = &self.metric;
        o.p32(m.delay).p32(m.bandwidth).bytes(&m.mtu.to_be_bytes()[1..]);
        o.p8(m.hops).p8(m.reliability).p8(m.load).p8(self.tag).p8(self.flags).p8(self.prefix.len());
        if let std::net::IpAddr::V4(a) = self.prefix.addr() {
            o.bytes(&a.octets()[..octets(self.prefix.len())]);
        }
        let n = o.len() - start;
        o.set16(start + 2, n as u16);
    }

    /// The prefixes that one entry holds.
    fn read(external: bool, mut r: Rd, out: &mut Vec<Route>) -> Parse<()> {
        let nexthop = r.ipv4()?;
        let external = if external {
            let (router, asn, tag, metric) = (r.ipv4()?, r.u32()?, r.u32()?, r.u32()?);
            r.u16()?;
            Some(External { router, asn, tag, metric, proto: r.u8()?, flags: r.u8()? })
        } else {
            None
        };
        let (delay, bandwidth) = (r.u32()?, r.u32()?);
        let [a, b, c] = r.array()?;
        let mtu = u32::from_be_bytes([0, a, b, c]);
        let metric = Metric { delay, bandwidth, mtu, hops: r.u8()?, reliability: r.u8()?, load: r.u8()? };
        let (tag, flags) = (r.u8()?, r.u8()?);
        while !r.is_empty() {
            let len = r.u8()?;
            if len > 32 {
                return Err(Malformed);
            }
            let mut a = [0; 4];
            // Nobody should have to send a byte for the default route.
            let n = octets(len).min(if len == 0 { r.len() } else { 4 });
            a[..n].copy_from_slice(r.take(n)?);
            out.push(Route { prefix: Prefix::v4(u32::from_be_bytes(a), len), nexthop, metric, tag, flags, external });
        }
        Ok(())
    }
}

/// For a new process, as in packets.
impl Serialize for Route {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = Vec::with_capacity(Route::SIZE);
        self.write(&mut o);
        s.serialize_bytes(&o)
    }
}
impl<'a> Deserialize<'a> for Route {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Route, D::Error> {
        let b = bytes::deserialize(d)?;
        let mut r = Rd(&b);
        let mut all = vec![];
        let read = r.u16().and_then(|t| r.u16().and_then(|_| Route::read(t == tlv::EXTERNAL, r, &mut all)));
        match (read, &all[..]) {
            (Ok(()), [one]) => Ok(*one),
            _ => Err(de::Error::custom("not a route")),
        }
    }
}

/// Bytes of a prefix.
fn octets(len: u8) -> usize {
    (len as usize).div_ceil(8).max(1)
}

/// What hellos carry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hello {
    /// With the hold time in seconds.
    pub parameters: Option<(Weights, u16)>,
    pub software: Option<[u8; 4]>,
    /// These shall ignore the next multicast packet with the conditional flag.
    pub busy: Vec<Ipv4Addr>,
    /// The number of that packet.
    pub next_multicast: Option<u32>,
    /// Neighbors that are no longer wanted.
    pub terminated: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub op: Op,
    pub flags: u32,
    /// 0: not reliable.
    pub seq: u32,
    pub ack: u32,
    pub asn: u16,
    pub hello: Hello,
    pub routes: Vec<Route>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    #[default]
    None,
    Md5,
    Sha256,
}

/// A key to sign with.
#[derive(Clone, Copy, Debug)]
pub struct Signer<'a> {
    pub mode: AuthMode,
    pub id: u32,
    pub secret: &'a str,
    /// Our address; it is part of the key for SHA-256.
    pub source: Ipv4Addr,
}

/// How many bytes authentication adds.
pub fn auth_size(m: AuthMode) -> usize {
    match m {
        AuthMode::None => 0,
        AuthMode::Md5 => 40,
        AuthMode::Sha256 => 56,
    }
}

/// Where the digest begins: after the header and type, length, kind, digest length, key
/// number, key sequence and padding.
const DIGEST: usize = HEADER + 24;

impl Packet {
    pub fn new(op: Op, asn: u16) -> Packet {
        Packet { op, flags: 0, seq: 0, ack: 0, asn, hello: Hello::default(), routes: vec![] }
    }

    pub fn encode(&self, sign: Option<Signer>) -> Vec<u8> {
        let mut o = Vec::with_capacity(HEADER + 80 + self.routes.len() * Route::SIZE);
        o.p8(VERSION).p8(self.op as u8).p16(0).p32(self.flags).p32(self.seq).p32(self.ack).p16(0).p16(self.asn);
        let sign = sign.filter(|s| s.mode != AuthMode::None);
        if let Some(s) = sign {
            let (kind, n) = if s.mode == AuthMode::Md5 { (2, 16) } else { (3, 32) };
            o.p16(tlv::AUTHENTICATION).p16(auth_size(s.mode) as u16).p16(kind).p16(n as u16).p32(s.id).p32(0);
            o.resize(DIGEST + n, 0);
        }
        let h = &self.hello;
        if let Some((k, hold)) = h.parameters {
            o.p16(tlv::PARAMETERS).p16(12).bytes(&k).p16(hold);
        }
        if let Some(v) = h.software {
            o.p16(tlv::SOFTWARE).p16(8).bytes(&v);
        }
        let list = |o: &mut Vec<u8>, t, all: &[Ipv4Addr]| {
            if !all.is_empty() {
                o.p16(t).p16(4 + 5 * all.len() as u16);
                for a in all {
                    o.p8(4).bytes(&a.octets());
                }
            }
        };
        list(&mut o, tlv::SEQUENCE, &h.busy);
        if let Some(n) = h.next_multicast {
            o.p16(tlv::NEXT_MULTICAST).p16(8).p32(n);
        }
        list(&mut o, tlv::TERMINATION, &h.terminated);
        self.routes.iter().for_each(|r| r.write(&mut o));
        if let Some(s) = sign {
            let d = digest(s, &o);
            o[DIGEST..DIGEST + d.len()].copy_from_slice(&d);
        }
        let c = checksum(&[&o]);
        o.set16(2, c);
        o
    }

    /// Does another packet with the same number say something else? It is the same in all
    /// versions, as a new process gets it from an old one.
    pub fn digest(&self) -> u64 {
        let mut o = Vec::with_capacity(5 + self.routes.len() * Route::SIZE);
        o.p8(self.op as u8).p32(self.flags);
        self.routes.iter().for_each(|r| r.write(&mut o));
        let d = md5(&[&o]);
        u64::from_be_bytes(std::array::from_fn(|i| d[i]))
    }

    pub fn decode(b: &[u8]) -> Result<Packet, &'static str> {
        if b.len() < HEADER {
            return Err("too short");
        }
        if b[0] != VERSION {
            return Err("unknown version");
        }
        if checksum(&[b]) != 0 {
            return Err("wrong checksum");
        }
        let op = Op::parse(b[1]).ok_or("unknown operation")?;
        let u = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut p = Packet { flags: u(4), seq: u(8), ack: u(12), asn: u(16) as u16, ..Packet::new(op, 0) };
        p.fields(Rd(&b[HEADER..])).map_err(|_| "malformed")?;
        Ok(p)
    }

    fn fields(&mut self, mut r: Rd) -> Parse<()> {
        while !r.is_empty() {
            let (t, n) = (r.u16()?, r.u16()? as usize);
            let mut v = r.sub(n.checked_sub(4).ok_or(Malformed)?)?;
            let h = &mut self.hello;
            let addrs = |mut v: Rd| -> Parse<Vec<Ipv4Addr>> {
                let mut all = vec![];
                while !v.is_empty() {
                    let n = v.u8()? as usize;
                    match (n, v.take(n)?) {
                        (4, a) => all.push(Rd(a).ipv4()?),
                        _ => continue,
                    }
                }
                Ok(all)
            };
            match t {
                tlv::PARAMETERS => h.parameters = Some((v.array()?, v.u16()?)),
                tlv::SOFTWARE => h.software = Some(v.array()?),
                tlv::SEQUENCE => h.busy = addrs(v)?,
                tlv::NEXT_MULTICAST => h.next_multicast = Some(v.u32()?),
                tlv::TERMINATION => h.terminated = addrs(v)?,
                tlv::INTERNAL | tlv::EXTERNAL => Route::read(t == tlv::EXTERNAL, v, &mut self.routes)?,
                _ => {}
            }
        }
        Ok(())
    }
}

/// The mode and number of the key that a packet is signed with.
pub fn auth_of(b: &[u8]) -> (AuthMode, u32) {
    let mut r = Rd(b.get(HEADER..).unwrap_or_default());
    let mut read = || -> Parse<(AuthMode, u32)> {
        let (t, _, kind, n, id) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?, r.u32()?);
        let mode = match (t, kind, n) {
            (tlv::AUTHENTICATION, 2, 16) => AuthMode::Md5,
            (tlv::AUTHENTICATION, 3, 32) => AuthMode::Sha256,
            _ => return Ok((AuthMode::None, 0)),
        };
        // The digest must be there.
        r.take(auth_size(mode).saturating_sub(12))?;
        Ok((mode, id))
    };
    read().unwrap_or_default()
}

/// Of a packet with zeros for the digest and the checksum.
fn digest(s: Signer, b: &[u8]) -> Vec<u8> {
    if s.mode == AuthMode::Sha256 {
        let key = format!("\n{}{}", s.secret, s.source);
        return Algo::Sha256.mac(key.as_bytes(), &[b]);
    }
    // Cisco's way: the start of the packet, the padded password, and then the routes.
    // What else hellos have is not included.
    let pad = [0; 16];
    let pad = &pad[s.secret.len().min(16)..];
    let rest = if b[1] == Op::Hello as u8 { &[][..] } else { b.get(DIGEST + 16..).unwrap_or_default() };
    md5(&[&b[..DIGEST], s.secret.as_bytes(), pad, rest]).to_vec()
}

/// Is a packet signed with this key?
pub fn verify(b: &[u8], s: Signer) -> bool {
    let n = auth_size(s.mode);
    if s.mode == AuthMode::None || auth_of(b).0 != s.mode {
        return false;
    }
    let end = HEADER + n;
    let theirs = &b[DIGEST..end];
    let mut z = b.to_vec();
    z[2..4].fill(0);
    z[DIGEST..end].fill(0);
    equal(&digest(s, &z), theirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(p: &str) -> Route {
        let metric = Metric::new(100_000, 10, 255, 1, 1500);
        Route { prefix: p.parse().unwrap(), nexthop: Ipv4Addr::UNSPECIFIED, metric, tag: 0, flags: 0, external: None }
    }

    fn sample() -> Packet {
        let e = External { router: Ipv4Addr::new(1, 1, 1, 1), asn: 65000, tag: 7, metric: 20, proto: 9, flags: 0 };
        let all = ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/9", "172.16.0.0/16", "192.0.2.0/24", "192.0.2.128/25", "192.0.2.1/32"];
        let mut routes: Vec<Route> = all.map(route).to_vec();
        routes.push(Route { external: Some(e), flags: ROUTE_ACTIVE, ..route("198.51.100.0/24") });
        Packet { flags: flag::END_OF_TABLE, seq: 5, ack: 6, routes, ..Packet::new(Op::Update, 100) }
    }

    #[test]
    fn metrics() {
        const K: Weights = [1, 0, 1, 0, 0, 0];
        let (i, none) = (Metric::new(100_000, 10, 255, 1, 1500), Metric::UNREACHABLE);
        assert_eq!((i.distance(&K), i.over(&i).distance(&K)), (28160, 30720));
        assert_eq!((i.over(&i).hops, i.over(&none), none.distance(&K)), (1, none, INFINITY));
        assert_eq!(Metric::new(1, u32::MAX, 1, 255, 1).distance(&[255; 6]), INFINITY - 1);
        let m = Metric { load: 128, reliability: 254, ..i };
        // Bandwidth 25600, delay 2560.
        assert_eq!(m.distance(&[1, 1, 1, 0, 0, 0]), 25600 + 200 + 2560);
        assert_eq!(m.distance(&[1, 0, 1, 1, 255, 0]), 28160);
        assert_eq!(Metric::new(0, 0, 1, 1, 1), Metric { bandwidth: 2_560_000_000, delay: 256, ..Metric::new(1, 1, 1, 1, 1) });
    }

    #[test]
    fn round_trip() {
        let p = sample();
        assert_eq!(Packet::decode(&p.encode(None)).unwrap(), p);
        let a = |n| Ipv4Addr::new(10, 0, 0, n);
        assert_eq!((p.digest(), Packet { seq: 1, ack: 1, ..p.clone() }.digest()), (0x3214a74eef8346af, p.digest()));
        let hello = Hello { parameters: Some(([1, 0, 1, 0, 0, 0], 15)), software: Some(SOFTWARE), busy: vec![a(1), a(2)], next_multicast: Some(9), terminated: vec![a(3)] };
        let p = Packet { hello, ..Packet::new(Op::Hello, 1) };
        assert_eq!(Packet::decode(&p.encode(None)).unwrap(), p);
    }

    #[test]
    fn layout() {
        let p = Packet { seq: 1, routes: vec![route("192.0.2.0/24")], ..Packet::new(Op::Update, 100) };
        let b = p.encode(None);
        assert_eq!(b[..2], [2, 1]);
        assert_eq!(b[4..20], [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 100]);
        assert_eq!(b[20..], [1, 2, 0, 28, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 100, 0, 0, 5, 220, 0, 255, 1, 0, 0, 24, 192, 0, 2]);
        // Several prefixes in one entry, and a default route without a byte.
        let mut b = b;
        b.extend([25, 192, 0, 2, 128, 0]);
        b.set16(22, 34);
        b.set16(2, 0);
        let c = checksum(&[&b]);
        b.set16(2, c);
        let got = Packet::decode(&b).unwrap().routes;
        assert_eq!(got, ["192.0.2.0/24", "192.0.2.128/25", "0.0.0.0/0"].map(route));
    }

    #[test]
    fn authentication() {
        let key = |mode, secret, n| Signer { mode, id: 3, secret, source: Ipv4Addr::new(10, 0, 0, n) };
        for (mode, long) in [(AuthMode::Md5, "a password of more than sixteen characters"), (AuthMode::Sha256, "short")] {
            let good = key(mode, long, 1);
            let b = sample().encode(Some(good));
            assert_eq!(Packet::decode(&b).unwrap(), sample());
            assert_eq!((auth_of(&b), b.len()), ((mode, 3), sample().encode(None).len() + auth_size(mode)));
            assert!(verify(&b, good) && !verify(&b, key(mode, "other", 1)));
            assert_eq!(verify(&b, key(mode, long, 2)), mode == AuthMode::Md5);
            for i in [0, 5, 60, b.len() - 1] {
                let mut c = b.clone();
                c[i] ^= 1;
                assert!(!verify(&c, good), "{i}");
            }
            assert!(!verify(&sample().encode(None), good));
            assert!(!verify(&b[..40], good));
        }
        let b = sample().encode(None);
        assert_eq!(auth_of(&b), (AuthMode::None, 0));
    }

    /// The digests that FRR 10.7 makes.

    #[test]
    fn nonsense() {
        let b = sample().encode(None);
        for n in 0..b.len() {
            assert!(Packet::decode(&b[..n]).is_err());
            // With a correct checksum it gets further.
            let mut c = b[..n].to_vec();
            if n >= 20 {
                c.set16(2, 0);
                let s = checksum(&[&c]);
                c.set16(2, s);
                let _ = Packet::decode(&c);
            }
        }
        let mut r = proto_rt::Rng::new(1);
        for _ in 0..20_000 {
            let mut c = b.clone();
            for _ in 0..3 {
                let i = r.range(4, c.len() as u64 - 1) as usize;
                c[i] = r.u64() as u8;
            }
            c.set16(2, 0);
            let s = checksum(&[&c]);
            c.set16(2, s);
            let _ = Packet::decode(&c);
            auth_of(&c);
        }
    }
}
