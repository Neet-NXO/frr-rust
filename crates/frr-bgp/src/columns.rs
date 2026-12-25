//! Large tables for another process (`engine::handover`): one byte string for each field
//! of all rows. That is compact, and a field that is new does not disturb older versions.

use serde::{Deserialize, Serialize};

/// Numbers of one size, little endian, or octets.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Column(#[serde(with = "module_api::handover::bytes")] pub Vec<u8>);

impl Column {
    pub fn put<const N: usize>(&mut self, v: [u8; N]) {
        self.0.extend_from_slice(&v);
    }
    pub fn u16(&mut self, v: u16) {
        self.put(v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.put(v.to_le_bytes());
    }
    pub fn rows<const N: usize>(&self) -> impl ExactSizeIterator<Item = [u8; N]> + '_ {
        self.0.chunks_exact(N).map(|c| c.try_into().expect("so many"))
    }
    pub fn u16s(&self) -> impl ExactSizeIterator<Item = u16> + '_ {
        self.rows().map(u16::from_le_bytes)
    }
    pub fn u32s(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        self.rows().map(u32::from_le_bytes)
    }
    /// The row, or what counts for all in a version that does not have this column.
    pub fn at<const N: usize>(&self, i: usize) -> [u8; N] {
        self.0.get(i * N..(i + 1) * N).map_or([0; N], |b| b.try_into().expect("so many"))
    }
    pub fn u16_at(&self, i: usize) -> u16 {
        u16::from_le_bytes(self.at(i))
    }
    pub fn u32_at(&self, i: usize) -> u32 {
        u32::from_le_bytes(self.at(i))
    }
}

impl FromIterator<u32> for Column {
    fn from_iter<T: IntoIterator<Item = u32>>(all: T) -> Column {
        let mut c = Column::default();
        all.into_iter().for_each(|v| c.u32(v));
        c
    }
}

/// Byte strings of any length.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Strings {
    len: Column,
    data: Column,
}

impl Strings {
    pub fn put(&mut self, b: &[u8]) {
        self.len.u32(b.len() as u32);
        self.data.0.extend_from_slice(b);
    }
    /// `None` after the last one, or if something is missing.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let mut left = &self.data.0[..];
        self.len.u32s().map_while(move |n| {
            let (a, b) = left.split_at_checked(n as usize)?;
            left = b;
            Some(a)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows() {
        let c: Column = [1u32, u32::MAX, 3].into_iter().collect();
        assert_eq!(c.u32s().collect::<Vec<_>>(), [1, u32::MAX, 3]);
        assert_eq!((c.u32_at(1), c.u32_at(3)), (u32::MAX, 0));
        let mut s = Strings::default();
        let all: [&[u8]; 4] = [b"ab", b"", b"c", &[0; 300]];
        all.iter().for_each(|x| s.put(x));
        assert_eq!(s.iter().collect::<Vec<_>>(), all);
        s.data.0.pop();
        assert_eq!(s.iter().count(), 3);
    }
}
