/// The Internet checksum. Over data that contains its own checksum the result is 0.
pub fn inet(parts: &[&[u8]]) -> u16 {
    let mut s = 0u32;
    for p in parts {
        for c in p.chunks(2) {
            s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
        s = (s & 0xffff) + (s >> 16);
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn sums(data: &[u8]) -> (i64, i64) {
    let (mut c0, mut c1) = (0u32, 0u32);
    for chunk in data.chunks(4096) {
        for b in chunk {
            c0 += *b as u32;
            c1 += c0;
        }
        c0 %= 255;
        c1 %= 255;
    }
    (c0 as i64, c1 as i64)
}

/// Fletcher checksum (ISO 8473) of `data`, whose bytes `at` and `at + 1` hold
/// the checksum and count as zero.
pub fn fletcher(data: &[u8], at: usize) -> u16 {
    let (mut c0, mut c1) = sums(data);
    let (a, b) = (data[at] as i64, data[at + 1] as i64);
    let n = data.len() as i64;
    let at = at as i64;
    c0 -= a + b;
    c1 -= a * (n - at) + b * (n - at - 1);
    let mut x = ((n - at - 1) * c0 - c1).rem_euclid(255);
    let mut y = (c1 - (n - at) * c0).rem_euclid(255);
    if x == 0 {
        x = 255;
    }
    if y == 0 {
        y = 255;
    }
    (x as u16) << 8 | y as u16
}

pub fn fletcher_ok(data: &[u8]) -> bool {
    sums(data) == (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fletcher_round_trip() {
        for n in [20usize, 47, 300, 1500, 9000] {
            for at in [0, 14, n - 2] {
                let mut d: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
                let c = fletcher(&d, at);
                d[at..at + 2].copy_from_slice(&c.to_be_bytes());
                assert!(fletcher_ok(&d), "{n} {at}");
                assert_eq!(fletcher(&d, at), c);
                d[n / 2] ^= 1;
                assert!(!fletcher_ok(&d));
            }
        }
    }
    #[test]
    fn internet() {
        let mut d = [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7];
        let c = inet(&[&d]);
        assert_eq!(c, 0xb861);
        d[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(inet(&[&d]), 0);
    }
}
