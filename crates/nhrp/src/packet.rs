//! Packets of RFC 2332, with the traffic indication and the extensions of DMVPN.

use proto_rt::wire::{checksum, Malformed, Parse, Rd, Wr};
use std::net::IpAddr;

/// The Ethernet type under which GRE carries NHRP.
pub const ETHERTYPE: u16 = 0x2001;
pub const IPV4: u16 = 0x0800;
pub const IPV6: u16 = 0x86dd;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    ResolutionRequest = 1,
    ResolutionReply,
    RegistrationRequest,
    RegistrationReply,
    PurgeRequest,
    PurgeReply,
    Error,
    /// "There is a shorter way": sent by hubs about a packet they have forwarded.
    TrafficIndication,
}

impl Kind {
    pub fn is_reply(self) -> bool {
        matches!(self, Kind::ResolutionReply | Kind::RegistrationReply | Kind::PurgeReply)
    }
    pub fn is_request(self) -> bool {
        matches!(self, Kind::ResolutionRequest | Kind::RegistrationRequest | Kind::PurgeRequest)
    }
}

/// Extension types, and the flag that says that a receiver must know it.
pub mod ext {
    pub const COMPULSORY: u16 = 0x8000;
    pub const END: u16 = 0;
    pub const RESPONDER: u16 = 3;
    pub const FORWARD_NHS: u16 = 4;
    pub const REVERSE_NHS: u16 = 5;
    pub const AUTHENTICATION: u16 = 7;
    pub const NAT: u16 = 9;
}

pub mod flag {
    pub const SOURCE_IS_ROUTER: u16 = 0x8000;
    pub const AUTHORITATIVE: u16 = 0x4000;
    pub const DESTINATION_STABLE: u16 = 0x2000;
    pub const SOURCE_STABLE: u16 = 0x0800;
    pub const NAT: u16 = 0x0002;
    /// In registrations.
    pub const UNIQUE: u16 = 0x8000;
    /// In purge requests.
    pub const NO_REPLY: u16 = 0x8000;
}

pub mod error {
    pub const UNREACHABLE: u16 = 6;
    pub const AUTHENTICATION: u16 = 11;
    pub const HOP_COUNT: u16 = 15;
}

pub mod code {
    pub const SUCCESS: u8 = 0;
    pub const PROHIBITED: u8 = 4;
    pub const NOT_UNIQUE: u8 = 13;
}

/// Client information entry: a protocol address and where it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cie {
    pub code: u8,
    pub prefix: u8,
    pub mtu: u16,
    pub hold: u16,
    /// Left out: as in the header.
    pub nbma: Option<IpAddr>,
    pub proto: Option<IpAddr>,
}

impl Cie {
    pub fn write(&self, o: &mut Vec<u8>) {
        let len = |a: Option<IpAddr>| a.map_or(0, |a| octets(a) as u8);
        o.p8(self.code).p8(self.prefix).p16(0).p16(self.mtu).p16(self.hold);
        o.p8(len(self.nbma)).p8(0).p8(len(self.proto)).p8(0);
        [self.nbma, self.proto].into_iter().flatten().for_each(|a| {
            o.addr(a);
        });
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut o = vec![];
        self.write(&mut o);
        o
    }
}

/// Entries up to the first that makes no sense.
pub fn cies(b: &[u8], v6: bool) -> Vec<Cie> {
    let one = |r: &mut Rd| -> Parse<Cie> {
        let (code, prefix, _) = (r.u8()?, r.u8()?, r.u16()?);
        let (mtu, hold) = (r.u16()?, r.u16()?);
        let (n, sub, p, _) = (r.u8()? as usize, r.u8()? as usize, r.u8()? as usize, r.u8()?);
        // Sub-addresses are part of some NBMA address types, but not of IP.
        let nbma = if n + sub > 0 { Some(address(r.take(n + sub)?, None)?) } else { None };
        let proto = if p > 0 { Some(address(r.take(p)?, Some(v6))?) } else { None };
        Ok(Cie { code, prefix, mtu, hold, nbma, proto })
    };
    let mut r = Rd(b);
    std::iter::from_fn(|| if r.is_empty() { None } else { one(&mut r).ok() }).collect()
}

pub fn octets(a: IpAddr) -> usize {
    if a.is_ipv6() { 16 } else { 4 }
}
pub fn bits(a: IpAddr) -> u8 {
    8 * octets(a) as u8
}

fn address(b: &[u8], v6: Option<bool>) -> Parse<IpAddr> {
    let mut r = Rd(b);
    let a: IpAddr = match b.len() {
        4 => r.ipv4()?.into(),
        16 => r.ipv6()?.into(),
        _ => return Err(Malformed),
    };
    if v6.is_some_and(|v| v != a.is_ipv6()) { Err(Malformed) } else { Ok(a) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    pub hops: u8,
    pub flags: u16,
    /// Of a request and its reply. In errors: code and offset.
    pub id: u32,
    pub src_nbma: IpAddr,
    /// Requests and replies have the same addresses in the same places: this one is
    /// always who has asked.
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Client information entries, or in errors and indications the packet that
    /// they are about.
    pub body: Vec<u8>,
    pub exts: Vec<(u16, Vec<u8>)>,
}

const FIXED: usize = 28;

impl Packet {
    pub fn new(kind: Kind, src_nbma: IpAddr, src: IpAddr, dst: IpAddr) -> Packet {
        Packet { kind, hops: 64, flags: 0, id: 0, src_nbma, src, dst, body: vec![], exts: vec![] }
    }
    pub fn v6(&self) -> bool {
        self.src.is_ipv6()
    }
    pub fn cies(&self) -> Vec<Cie> {
        cies(&self.body, self.v6())
    }
    pub fn extension(&self, ty: u16) -> Option<&[u8]> {
        self.exts.iter().find(|e| e.0 & !ext::COMPULSORY == ty).map(|e| &e.1[..])
    }
    pub fn error_code(&self) -> u16 {
        (self.id >> 16) as u16
    }

    /// `auth`: the authentication extension to add.
    pub fn encode(&self, auth: Option<&[u8]>) -> Vec<u8> {
        let mut o = Vec::with_capacity(200);
        self.header(&mut o);
        o.bytes(&self.body);
        let auth = auth.map(|a| (ext::AUTHENTICATION | ext::COMPULSORY, a));
        let mut all = self.exts.iter().map(|e| (e.0, &e.1[..])).chain(auth).peekable();
        if all.peek().is_some() {
            let at = o.len() as u16;
            o.set16(14, at);
            all.for_each(|(t, d)| {
                o.p16(t).p16(d.len() as u16).bytes(d);
            });
            o.p16(ext::END | ext::COMPULSORY).p16(0);
        }
        let size = o.len() as u16;
        o.set16(10, size);
        let c = checksum(&[&o]);
        o.set16(12, c);
        o
    }

    fn header(&self, o: &mut Vec<u8>) {
        o.p16(if self.src_nbma.is_ipv6() { 2 } else { 1 }).p16(if self.v6() { IPV6 } else { IPV4 });
        o.bytes(&[0; 5]).p8(self.hops).p16(0).p16(0).p16(0).p8(1).p8(self.kind as u8);
        o.p8(octets(self.src_nbma) as u8).p8(0).p8(octets(self.src) as u8).p8(octets(self.dst) as u8);
        o.p16(self.flags).p32(self.id);
        o.addr(self.src_nbma).addr(self.src).addr(self.dst);
    }

    /// The part up to the addresses, which errors quote.
    pub fn quote(&self) -> Vec<u8> {
        let mut o = vec![];
        self.header(&mut o);
        o
    }

    pub fn decode(b: &[u8]) -> Result<Packet, &'static str> {
        let size = b.get(10..12).map_or(0, |s| u16::from_be_bytes([s[0], s[1]]) as usize);
        if size > b.len() {
            return Err("truncated");
        }
        // There may be padding behind it.
        if checksum(&[b]) != 0 && checksum(&[&b[..size]]) != 0 {
            return Err("bad checksum");
        }
        let b = if size == 0 { b } else { &b[..size] };
        let (mut p, at) = Packet::decode_header(b)?;
        let off = u16::from_be_bytes([b[14], b[15]]) as usize;
        if off == 0 {
            p.body = b[at..].to_vec();
            return Ok(p);
        }
        if off < at || off > b.len() {
            return Err("bad extension offset");
        }
        p.body = b[at..off].to_vec();
        let mut r = Rd(&b[off..]);
        while !r.is_empty() {
            let mut one = || -> Parse<(u16, Vec<u8>)> {
                let (t, n) = (r.u16()?, r.u16()? as usize);
                Ok((t, r.take(n)?.to_vec()))
            };
            let e = one().map_err(|_| "bad extension")?;
            if e.0 & !ext::COMPULSORY == ext::END {
                break;
            }
            p.exts.push(e);
        }
        Ok(p)
    }

    /// Also for the quote in an error, which has nothing behind the addresses.
    /// Returns where they end.
    pub fn decode_header(b: &[u8]) -> Result<(Packet, usize), &'static str> {
        const SHORT: &str = "corrupt header";
        let mut r = Rd(b);
        let f = r.take(FIXED).map_err(|_| SHORT)?;
        let u = |i: usize| u16::from_be_bytes([f[i], f[i + 1]]);
        if f[16] != 1 {
            return Err("unknown version");
        }
        let v6 = match u(2) {
            IPV4 => false,
            IPV6 => true,
            _ => return Err("unknown protocol type"),
        };
        if !matches!(u(0), 1 | 2) {
            return Err("unknown NBMA address family");
        }
        use Kind::*;
        const KINDS: [Kind; 8] = [ResolutionRequest, ResolutionReply, RegistrationRequest, RegistrationReply, PurgeRequest, PurgeReply, Error, TrafficIndication];
        let kind = *KINDS.get((f[17] as usize).wrapping_sub(1)).ok_or("unknown packet type")?;
        let mut a = |n: usize, v6| address(r.take(n)?, Some(v6));
        let src_nbma = a(f[18] as usize + f[19] as usize, u(0) == 2).map_err(|_| SHORT)?;
        let src = a(f[20] as usize, v6).map_err(|_| SHORT)?;
        let dst = a(f[21] as usize, v6).map_err(|_| SHORT)?;
        let id = u32::from_be_bytes([f[24], f[25], f[26], f[27]]);
        let p = Packet { kind, hops: f[9], flags: u(22), id, src_nbma, src, dst, body: vec![], exts: vec![] };
        Ok((p, b.len() - r.len()))
    }
}

/// Source and destination of an IP packet.
pub fn ip_addresses(p: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let v6 = match p.first()? >> 4 {
        4 => false,
        6 => true,
        _ => return None,
    };
    let (at, n) = if v6 { (8, 16) } else { (12, 4) };
    let a = |i| address(p.get(i..i + n)?, Some(v6)).ok();
    Some((a(at)?, a(at + n)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sample() -> Packet {
        let mut p = Packet::new(Kind::RegistrationRequest, ip("192.0.2.1"), ip("10.0.0.1"), ip("10.0.0.2"));
        (p.flags, p.id, p.hops) = (0x8002, 7, 1);
        p.body = Cie { prefix: 0xff, mtu: 1400, hold: 600, ..Default::default() }.bytes();
        p.exts.push((ext::RESPONDER | ext::COMPULSORY, vec![]));
        p.exts.push((ext::NAT, Cie { nbma: Some(ip("192.0.2.9")), proto: Some(ip("10.0.0.2")), prefix: 32, ..Default::default() }.bytes()));
        p
    }

    #[test]
    fn layout() {
        let b = sample().encode(Some(b"\0\0\0\x01pw"));
        let hex: String = b.iter().map(|b| format!("{b:02x}")).collect();
        let want = concat!(
            "0001", "0800", "0000000000", "01", "0076", "CCCC", "0034", "01", "03", "04", "00", "04", "04", "8002", "00000007",
            "c0000201", "0a000001", "0a000002",
            "00ff0000", "05780258", "00000000",
            "80030000",
            "00090014", "00200000", "00000000", "04000400", "c0000209", "0a000002",
            "80070006", "000000017077",
            "80000000"
        );
        let sum = &hex[24..28];
        assert_eq!(hex, want.replace("CCCC", sum).replace("0076", &format!("{:04x}", b.len())));
        assert_eq!(checksum(&[&b]), 0);
    }

    #[test]
    fn round_trip() {
        let mut p = sample();
        let mut b = p.encode(Some(b"\0\0\0\x01pw"));
        assert_eq!(Packet::decode(&b).unwrap().extension(ext::AUTHENTICATION), Some(&b"\0\0\0\x01pw"[..]));
        b.extend([0; 5]);
        p.exts.push((ext::AUTHENTICATION | ext::COMPULSORY, b"\0\0\0\x01pw".to_vec()));
        assert_eq!(Packet::decode(&b).unwrap(), p);
        assert_eq!(p.cies()[0].hold, 600);
        let nat = cies(p.extension(ext::NAT).unwrap(), false);
        assert_eq!(nat[0].nbma, Some(ip("192.0.2.9")));
        // IPv6 over IPv4, no extensions.
        let mut p = Packet::new(Kind::ResolutionReply, ip("192.0.2.1"), ip("2001:db8::1"), ip("2001:db8::2"));
        p.body = Cie { proto: Some(ip("2001:db8::3")), ..Default::default() }.bytes();
        assert_eq!(Packet::decode(&p.encode(None)).unwrap(), p);
        assert_eq!(p.cies()[0].proto, Some(ip("2001:db8::3")));
        // A quote.
        assert_eq!(Packet::decode_header(&p.quote()).unwrap().0.dst, p.dst);
    }

    #[test]
    fn nonsense() {
        let good = sample().encode(None);
        for n in 0..good.len() {
            assert!(Packet::decode(&good[..n]).is_err(), "{n}");
        }
        // Whatever is wrong, it must not panic.
        for i in 0..good.len() {
            for v in [0, 1, 4, 16, 0x7f, 0xff] {
                let mut b = good.clone();
                b[i] = v;
                b.set16(12, 0);
                let c = checksum(&[&b]);
                b.set16(12, c);
                if let Ok(p) = Packet::decode(&b) {
                    p.cies();
                    p.exts.iter().for_each(|e| drop(cies(&e.1, false)));
                }
            }
        }
        let mut b = good.clone();
        b[30] ^= 1;
        assert_eq!(Packet::decode(&b), Err("bad checksum"));
        // An address of the wrong family.
        assert!(cies(&Cie { proto: Some(ip("::1")), ..Default::default() }.bytes(), false).is_empty());
    }

    #[test]
    fn addresses_of_ip_packets() {
        let mut p = vec![0x45; 20];
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        assert_eq!(ip_addresses(&p), Some((ip("10.0.0.1"), ip("10.0.0.2"))));
        assert_eq!(ip_addresses(&p[..19]), None);
        let mut p = vec![0x60; 40];
        p[8..40].copy_from_slice(&[ip("::1"), ip("::2")].map(|a| if let IpAddr::V6(a) = a { a.octets() } else { [0; 16] }).concat());
        assert_eq!(ip_addresses(&p), Some((ip("::1"), ip("::2"))));
    }
}
