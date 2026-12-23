//! Advertisements, and what tells the hosts of a new master.

use proto_rt::wire::{checksum, pseudo4, pseudo6, Rd, Wr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO: u8 = 112;
pub const TTL: u8 = 255;
pub const GROUP4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
pub const GROUP6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

const ADVERTISEMENT: u8 = 1;

pub type Mac = [u8; 6];

/// The address that all routers of a virtual router share.
pub fn virtual_mac(v6: bool, vrid: u8) -> Mac {
    [0, 0, 0x5e, 0, 1 + v6 as u8, vrid]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advert {
    pub version: u8,
    pub vrid: u8,
    /// 0: the master stops.
    pub priority: u8,
    /// In hundredths of a second. Version 2 only has whole seconds.
    pub interval: u16,
    pub addrs: Vec<IpAddr>,
}

fn sum(src: IpAddr, p: &[u8], pseudo: bool) -> u16 {
    match src {
        IpAddr::V6(s) => checksum(&[&pseudo6(s, GROUP6, p.len() as u32, PROTO), p]),
        IpAddr::V4(s) if pseudo => checksum(&[&pseudo4(s, GROUP4, p.len() as u16, PROTO), p]),
        _ => checksum(&[p]),
    }
}

/// Whole seconds, as version 2 has them.
pub fn seconds(interval: u16) -> u8 {
    (interval / 100).clamp(1, 255) as u8
}

impl Advert {
    /// `pseudo`: the checksum of version 3 also covers the addresses of the
    /// IPv4 header, on which implementations disagree.
    pub fn encode(&self, src: IpAddr, pseudo: bool) -> Vec<u8> {
        let mut o = vec![self.version << 4 | ADVERTISEMENT, self.vrid, self.priority, self.addrs.len() as u8];
        if self.version == 2 {
            // No authentication.
            o.p8(0).p8(seconds(self.interval));
        } else {
            o.p16(self.interval & 0xfff);
        }
        o.p16(0);
        for a in &self.addrs {
            match a {
                IpAddr::V4(a) => o.extend(a.octets()),
                IpAddr::V6(a) => o.extend(a.octets()),
            }
        }
        if self.version == 2 {
            o.extend([0; 8]);
        }
        let c = sum(src, &o, pseudo && self.version == 3);
        o[6..8].copy_from_slice(&c.to_be_bytes());
        o
    }

    pub fn decode(p: &[u8], src: IpAddr, version: u8, pseudo: bool) -> Result<Advert, &'static str> {
        if p.len() < 8 {
            return Err("too short");
        }
        if p[0] >> 4 != version {
            return Err("another version");
        }
        if p[0] & 15 != ADVERTISEMENT {
            return Err("unknown type");
        }
        let size = if src.is_ipv6() { 16 } else { 4 };
        if p.len() != 8 + size * p[3] as usize + if version == 2 { 8 } else { 0 } {
            return Err("wrong length");
        }
        if sum(src, p, pseudo && version == 3) != 0 {
            return Err("wrong checksum");
        }
        if version == 2 && p[4] != 0 {
            return Err("authentication is not supported");
        }
        let mut r = Rd(&p[8..]);
        let addrs = (0..p[3]).map(|_| if size == 16 { r.ipv6().map(IpAddr::V6) } else { r.ipv4().map(IpAddr::V4) });
        let interval = if version == 2 { p[5] as u16 * 100 } else { u16::from_be_bytes([p[4], p[5]]) & 0xfff };
        Ok(Advert { version, vrid: p[1], priority: p[2], interval, addrs: addrs.collect::<Result<_, _>>().map_err(|_| "too short")? })
    }
}

/// The Ethernet frame that tells all hosts that `a` is at `mac`: a gratuitous
/// ARP request or an unsolicited neighbor advertisement.
pub fn announcement(mac: Mac, a: IpAddr) -> Vec<u8> {
    let mut o = vec![];
    match a {
        IpAddr::V4(a) => {
            o.extend([0xff; 6]);
            o.extend(mac);
            o.p16(0x0806).p16(1).p16(0x0800).p8(6).p8(4).p16(1);
            o.extend(mac);
            o.extend(a.octets());
            o.extend([0xff; 6]);
            o.extend(a.octets());
        }
        IpAddr::V6(a) => {
            // From a router, overriding what is known.
            let mut na = vec![136, 0, 0, 0, 0xa0, 0, 0, 0];
            na.extend(a.octets());
            na.extend([2, 1]);
            na.extend(mac);
            let c = checksum(&[&pseudo6(a, ALL_NODES, na.len() as u32, 58), &na]);
            na[2..4].copy_from_slice(&c.to_be_bytes());
            o.extend([0x33, 0x33, 0, 0, 0, 1]);
            o.extend(mac);
            o.p16(0x86dd).p32(6 << 28).p16(na.len() as u16).p8(58).p8(255);
            o.extend(a.octets());
            o.extend(ALL_NODES.octets());
            o.extend(na);
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn known_packet() {
        // Version 2: virtual router 1, priority 100, 1 s, 192.168.0.1.
        let a = Advert { version: 2, vrid: 1, priority: 100, interval: 100, addrs: vec![ip("192.168.0.1")] };
        let p = a.encode(ip("192.168.0.30"), true);
        assert_eq!(p, [0x21, 1, 100, 1, 0, 1, 0xba, 0x52, 192, 168, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn round_trip() {
        for (version, src, addrs, interval) in [
            (2, "10.0.0.1", vec!["10.0.0.7"], 300),
            (3, "10.0.0.1", vec!["10.0.0.7", "10.0.0.8"], 25),
            (3, "fe80::1", vec!["2001:db8::7"], 4095),
            (3, "fe80::1", vec![], 1),
        ] {
            let a = Advert { version, vrid: 9, priority: 254, interval, addrs: addrs.into_iter().map(ip).collect() };
            for pseudo in [false, true] {
                let p = a.encode(ip(src), pseudo);
                assert_eq!(Advert::decode(&p, ip(src), version, pseudo), Ok(a.clone()));
                let other = Advert::decode(&p, ip(src), version, !pseudo);
                assert_eq!(other.is_err(), version == 3 && src == "10.0.0.1");
                assert_eq!(Advert::decode(&p, ip(src), 5 - version, pseudo), Err("another version"));
                for i in 0..p.len() {
                    assert!(Advert::decode(&p[..i], ip(src), version, pseudo).is_err());
                    let mut q = p.clone();
                    q[i] ^= 0x10;
                    assert!(Advert::decode(&q, ip(src), version, pseudo).is_err());
                }
            }
        }
        assert_eq!((seconds(10), seconds(199), seconds(4095)), (1, 1, 40));
    }

    #[test]
    fn announcements() {
        let mac = virtual_mac(false, 5);
        let f = announcement(mac, ip("10.0.2.16"));
        assert_eq!(f.len(), 42);
        assert_eq!(f[6..14], [0, 0, 0x5e, 0, 1, 5, 8, 6]);
        assert_eq!(f[28..32], f[38..42]);
        let mac = virtual_mac(true, 5);
        let f = announcement(mac, ip("2001:db8::7"));
        assert_eq!(f.len(), 14 + 40 + 32);
        assert_eq!((f[10], f[20], f[54]), (2, 58, 136));
        let Rd(b) = Rd(&f[54..]);
        assert_eq!(checksum(&[&pseudo6("2001:db8::7".parse().unwrap(), ALL_NODES, 32, 58), b]), 0);
    }
}
