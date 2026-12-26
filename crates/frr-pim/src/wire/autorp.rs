//! Cisco's Auto-RP, over UDP port 496. IPv4 only.

use super::*;
use rib_api::Prefix;
use serde::{Deserialize, Serialize};

pub const PORT: u16 = 496;
pub const ANNOUNCE: IpAddr = IpAddr::V4(Ipv4Addr::new(224, 0, 1, 39));
pub const DISCOVERY: IpAddr = IpAddr::V4(Ipv4Addr::new(224, 0, 1, 40));

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRp {
    /// A mapping agent's discovery, rather than a candidate RP's announcement.
    pub discovery: bool,
    pub holdtime: u16,
    pub rps: Vec<RpEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpEntry {
    pub addr: IpAddr,
    /// `true`: the range is excluded.
    pub groups: Vec<(Prefix, bool)>,
}

impl AutoRp {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0x10 | if self.discovery { 2 } else { 1 }, self.rps.len() as u8];
        put16(&mut b, self.holdtime);
        put32(&mut b, 0);
        for r in &self.rps {
            put_ip(&mut b, r.addr);
            b.extend_from_slice(&[2, r.groups.len() as u8]);
            for (g, neg) in &r.groups {
                b.extend_from_slice(&[*neg as u8, g.len()]);
                put_ip(&mut b, g.addr());
            }
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<AutoRp> {
        let mut r = Reader(b);
        let (t, n, holdtime) = (r.u8()?, r.u8()?, r.u16()?);
        r.u32()?;
        if t >> 4 != 1 || !matches!(t & 15, 1 | 2) {
            return None;
        }
        let mut rps = vec![];
        for _ in 0..n {
            let (addr, version, n) = (r.v4()?, r.u8()? & 3, r.u8()?);
            let mut groups = vec![];
            for _ in 0..n {
                let (neg, len, g) = (r.u8()? & 1 != 0, r.u8()?, r.v4()?);
                if len > 32 {
                    return None;
                }
                let g = Prefix::new(g, len);
                if g.addr().is_multicast() && len >= 4 {
                    groups.push((g, neg));
                }
            }
            // Versions 0 (unknown) and 1 do not speak our protocol.
            if version >= 2 {
                rps.push(RpEntry { addr, groups });
            }
        }
        Some(AutoRp { discovery: t & 15 == 2, holdtime, rps })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let m = AutoRp {
            discovery: true,
            holdtime: 180,
            rps: vec![RpEntry {
                addr: "1.1.1.1".parse().unwrap(),
                groups: vec![("224.0.0.0/4".parse().unwrap(), false), ("232.0.0.0/8".parse().unwrap(), true)],
            }],
        };
        let b = m.encode();
        assert_eq!(AutoRp::decode(&b), Some(m));
        for n in 0..b.len() {
            assert_eq!(AutoRp::decode(&b[..n]), None);
        }
    }
}
