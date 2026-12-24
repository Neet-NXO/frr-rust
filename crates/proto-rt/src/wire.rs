//! Reading and writing packets.

use etherparse::checksum::Sum16BitWords;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A packet ended early or holds something impossible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed packet")
    }
}
impl std::error::Error for Malformed {}

pub type Parse<T> = Result<T, Malformed>;

/// Reads big-endian fields from the front of a slice; never panics.
#[derive(Clone, Copy, Debug)]
pub struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn take(&mut self, n: usize) -> Parse<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Malformed)?;
        self.0 = b;
        Ok(a)
    }
    /// A reader for the next `n` bytes.
    pub fn sub(&mut self, n: usize) -> Parse<Rd<'a>> {
        self.take(n).map(Rd)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
    pub fn array<const N: usize>(&mut self) -> Parse<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Parse<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Parse<u16> {
        self.array().map(u16::from_be_bytes)
    }
    pub fn u32(&mut self) -> Parse<u32> {
        self.array().map(u32::from_be_bytes)
    }
    pub fn u64(&mut self) -> Parse<u64> {
        self.array().map(u64::from_be_bytes)
    }
    pub fn ipv4(&mut self) -> Parse<Ipv4Addr> {
        self.array::<4>().map(Ipv4Addr::from)
    }
    pub fn ipv6(&mut self) -> Parse<Ipv6Addr> {
        self.array::<16>().map(Ipv6Addr::from)
    }
}

/// Appends big-endian fields.
pub trait Wr {
    fn p8(&mut self, v: u8) -> &mut Self;
    fn p16(&mut self, v: u16) -> &mut Self;
    fn p32(&mut self, v: u32) -> &mut Self;
    fn p64(&mut self, v: u64) -> &mut Self;
    fn bytes(&mut self, v: &[u8]) -> &mut Self;
    fn addr(&mut self, a: IpAddr) -> &mut Self;
    /// Overwrite two bytes written before.
    fn set16(&mut self, at: usize, v: u16);
}

impl Wr for Vec<u8> {
    fn p8(&mut self, v: u8) -> &mut Self {
        self.push(v);
        self
    }
    fn p16(&mut self, v: u16) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }
    fn p32(&mut self, v: u32) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }
    fn p64(&mut self, v: u64) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }
    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.extend_from_slice(v);
        self
    }
    fn addr(&mut self, a: IpAddr) -> &mut Self {
        match a {
            IpAddr::V4(a) => self.bytes(&a.octets()),
            IpAddr::V6(a) => self.bytes(&a.octets()),
        }
    }
    fn set16(&mut self, at: usize, v: u16) {
        self[at..at + 2].copy_from_slice(&v.to_be_bytes());
    }
}

/// The Internet checksum (RFC 1071) over several pieces; all but the last must
/// have an even length. Zero for data that contains a correct checksum.
pub fn checksum(parts: &[&[u8]]) -> u16 {
    let sum = parts.iter().fold(Sum16BitWords::new(), |s, p| s.add_slice(p));
    // It computes in the order of the machine.
    sum.ones_complement().to_be()
}

/// The IPv6 pseudo-header for a checksum.
pub fn pseudo6(src: Ipv6Addr, dst: Ipv6Addr, len: u32, proto: u8) -> [u8; 40] {
    let mut b = [0; 40];
    b[..16].copy_from_slice(&src.octets());
    b[16..32].copy_from_slice(&dst.octets());
    b[32..36].copy_from_slice(&len.to_be_bytes());
    b[39] = proto;
    b
}

/// The IPv4 pseudo-header for a checksum.
pub fn pseudo4(src: Ipv4Addr, dst: Ipv4Addr, len: u16, proto: u8) -> [u8; 12] {
    let mut b = [0; 12];
    b[..4].copy_from_slice(&src.octets());
    b[4..8].copy_from_slice(&dst.octets());
    b[9] = proto;
    b[10..].copy_from_slice(&len.to_be_bytes());
    b
}

#[test]
fn fields() {
    let mut b = vec![];
    b.p8(1)
        .p16(0x0203)
        .p32(4)
        .p64(5)
        .addr("10.0.0.1".parse().unwrap());
    let mut r = Rd(&b);
    assert_eq!(
        (r.u8(), r.u16(), r.u32(), r.u64()),
        (Ok(1), Ok(0x0203), Ok(4), Ok(5))
    );
    assert_eq!(r.ipv4(), Ok(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(r.u8(), Err(Malformed));
    // The example of RFC 1071, section 3.
    assert_eq!(
        checksum(&[&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]]),
        !0xddf2
    );
    // Carries out of any width that is added at once.
    let mut b = [0xff; 64];
    b[16..32].fill(0);
    b[16] = 1;
    assert_eq!(checksum(&[&b]), !0x0100);
    assert_eq!(checksum(&[&b[..16], &b[16..], &[1]]), !0x0200);
}
