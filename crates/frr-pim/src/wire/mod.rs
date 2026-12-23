//! Packet formats. Decoders never panic: anything malformed is `None`.

pub mod autorp;
pub mod gm;
pub mod msdp;
pub mod pim;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A cursor over received bytes.
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn v4(&mut self) -> Option<IpAddr> {
        self.u32().map(|v| IpAddr::V4(Ipv4Addr::from(v)))
    }
    pub fn v6(&mut self) -> Option<IpAddr> {
        self.take(16).map(|b| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).expect("16 bytes"))))
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn put16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}
pub fn put32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}
pub fn put_ip(b: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => b.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => b.extend_from_slice(&a.octets()),
    }
}

fn sum(mut acc: u32, b: &[u8]) -> u32 {
    for c in b.chunks(2) {
        acc += (c[0] as u32) << 8 | c.get(1).copied().unwrap_or(0) as u32;
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc
}

/// The Internet checksum. Over data that includes a correct one, the result is 0.
pub fn checksum(b: &[u8]) -> u16 {
    !(sum(0, b) as u16)
}

/// The same with the IPv6 pseudo header. For IPv4 addresses it is left out,
/// which is what both PIM and IGMP want.
pub fn checksum_ph(src: IpAddr, dst: IpAddr, proto: u8, len: usize, b: &[u8]) -> u16 {
    let acc = match (src, dst) {
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let a = sum(sum(0, &s.octets()), &d.octets());
            sum(sum(a, &(len as u32).to_be_bytes()), &[0, 0, 0, proto])
        }
        _ => 0,
    };
    !(sum(acc, b) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums() {
        let mut b = vec![0x20, 0, 0, 0, 1, 2, 3];
        let c = checksum(&b);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        assert_eq!(checksum(&b), 0);
        let (s, d) = ("fe80::1".parse().unwrap(), "ff02::d".parse().unwrap());
        b[2..4].fill(0);
        let c = checksum_ph(s, d, 103, b.len(), &b);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        assert_eq!(checksum_ph(s, d, 103, b.len(), &b), 0);
    }
}
