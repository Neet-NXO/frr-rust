//! Reading and writing packets.

/// Reads fields in order; `None` past the end.
#[derive(Clone, Copy, Debug)]
pub struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    #[inline]
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.arr::<1>().map(|a| a[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.arr().map(u16::from_be_bytes)
    }
    pub fn u24(&mut self) -> Option<u32> {
        self.arr::<3>().map(|a| u32::from_be_bytes([0, a[0], a[1], a[2]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.arr().map(u32::from_be_bytes)
    }
    pub fn u128(&mut self) -> Option<u128> {
        self.arr().map(u128::from_be_bytes)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub trait Wr {
    fn p8(&mut self, v: u8);
    fn p16(&mut self, v: u16);
    fn p24(&mut self, v: u32);
    fn p32(&mut self, v: u32);
    fn put(&mut self, v: &[u8]);
}

impl Wr for Vec<u8> {
    fn p8(&mut self, v: u8) {
        self.push(v);
    }
    fn p16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn p24(&mut self, v: u32) {
        self.extend_from_slice(&v.to_be_bytes()[1..]);
    }
    fn p32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn put(&mut self, v: &[u8]) {
        self.extend_from_slice(v);
    }
}

pub fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}
pub fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
pub fn ip4(v: u32) -> std::net::Ipv4Addr {
    v.into()
}
