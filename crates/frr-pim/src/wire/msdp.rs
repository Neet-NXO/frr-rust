//! MSDP (RFC 3618).

use super::*;

pub const PORT: u16 = 639;
/// The largest message we take. The RFC allows 9192 bytes for SA.
pub const MAX_LEN: usize = 9192;
/// Sources in one SA message.
pub const MAX_ENTRIES: usize = 120;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msdp {
    SourceActive { rp: IpAddr, entries: Vec<(IpAddr, IpAddr)> },
    KeepAlive,
    Unknown(u8),
}

impl Msdp {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Msdp::SourceActive { rp, entries } => {
                let mut b = vec![1];
                put16(&mut b, (8 + 12 * entries.len()) as u16);
                b.push(entries.len() as u8);
                put_ip(&mut b, *rp);
                for (s, g) in entries {
                    b.extend_from_slice(&[0, 0, 0, 32]);
                    put_ip(&mut b, *g);
                    put_ip(&mut b, *s);
                }
                b
            }
            Msdp::KeepAlive => vec![4, 0, 3],
            Msdp::Unknown(t) => vec![*t, 0, 3],
        }
    }

    /// Take one message from the front of a stream. `Ok(None)`: more bytes are
    /// needed. `Err`: the stream is broken.
    pub fn decode(b: &[u8]) -> Result<Option<(Msdp, usize)>, &'static str> {
        if b.len() < 3 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([b[1], b[2]]) as usize;
        if !(3..=MAX_LEN).contains(&len) {
            return Err("invalid-tlv-len");
        }
        if b.len() < len {
            return Ok(None);
        }
        let mut r = Reader(&b[3..len]);
        let m = match b[0] {
            1 => {
                let mut sa = || {
                    let (n, rp) = (r.u8()?, r.v4()?);
                    let mut entries = vec![];
                    for _ in 0..n {
                        let plen = r.u32()? & 0xff;
                        let (g, s) = (r.v4()?, r.v4()?);
                        // What follows may be an encapsulated data packet.
                        if plen == 32 && g.is_multicast() && !s.is_multicast() && !s.is_unspecified() {
                            entries.push((s, g));
                        }
                    }
                    Some(Msdp::SourceActive { rp, entries })
                };
                sa().ok_or("invalid-sa-len")?
            }
            4 => Msdp::KeepAlive,
            t => Msdp::Unknown(t),
        };
        Ok(Some((m, len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let sa = Msdp::SourceActive { rp: ip("1.1.1.1"), entries: vec![(ip("10.0.0.1"), ip("239.1.1.1"))] };
        let mut b = sa.encode();
        assert_eq!(b.len(), 20);
        b.extend(Msdp::KeepAlive.encode());
        for n in 0..20 {
            assert_eq!(Msdp::decode(&b[..n]), Ok(None));
        }
        assert_eq!(Msdp::decode(&b), Ok(Some((sa, 20))));
        assert_eq!(Msdp::decode(&b[20..]), Ok(Some((Msdp::KeepAlive, 3))));
        assert!(Msdp::decode(&[1, 0, 2, 0]).is_err());
        assert!(Msdp::decode(&[1, 0, 9, 5, 1, 1, 1, 1, 0]).is_err());
    }
}
