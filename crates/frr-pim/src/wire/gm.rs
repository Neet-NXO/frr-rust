//! Group management: IGMPv1/v2/v3 (RFC 1112, 2236, 3376) and MLDv1/v2 (RFC 2710,
//! 3810). Both protocols are decoded into the same [`Gm`] messages.

use super::*;

pub const IGMP: u8 = 2;
pub const ICMPV6: u8 = 58;

pub const IGMP_MTRACE_RESPONSE: u8 = 0x1e;
pub const IGMP_MTRACE_QUERY: u8 = 0x1f;

/// Record types of IGMPv3 and MLDv2 reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordType {
    IsIn = 1,
    IsEx = 2,
    ToIn = 3,
    ToEx = 4,
    Allow = 5,
    Block = 6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub ty: RecordType,
    pub group: IpAddr,
    pub sources: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// 1..=3 for IGMP, 1..=2 for MLD.
    pub version: u8,
    /// Unspecified: general query.
    pub group: IpAddr,
    pub max_resp_ms: u32,
    /// Do not touch timers (S).
    pub suppress: bool,
    /// Robustness.
    pub qrv: u8,
    /// Query interval in seconds.
    pub qqi: u32,
    pub sources: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gm {
    Query(Query),
    /// IGMPv1, IGMPv2 or MLDv1; `version` as in the query.
    OldReport { version: u8, group: IpAddr },
    Leave { group: IpAddr },
    Report(Vec<Record>),
}

/// The floating point format of times. `bits`: mantissa bits, 4 or 12.
fn unfloat(v: u32, bits: u32) -> u32 {
    let top = 1 << (bits + 3);
    if v < top {
        return v;
    }
    let (exp, mant) = (v >> bits & 7, v & ((1 << bits) - 1));
    (mant | 1 << bits) << (exp + 3)
}

fn float(v: u32, bits: u32) -> u32 {
    let top = 1 << (bits + 3);
    if v < top {
        return v;
    }
    let mut exp = 0;
    while exp < 7 && v >> (exp + 3) >= 1 << (bits + 1) {
        exp += 1;
    }
    let mant = (v >> (exp + 3)).min((1 << (bits + 1)) - 1) & ((1 << bits) - 1);
    top | exp << bits | mant
}

fn record_type(v: u8) -> Option<RecordType> {
    use RecordType::*;
    [IsIn, IsEx, ToIn, ToEx, Allow, Block].get((v as usize).checked_sub(1)?).copied()
}

fn finish(src: IpAddr, dst: IpAddr, mut b: Vec<u8>) -> Vec<u8> {
    let c = checksum_ph(src, dst, ICMPV6, b.len(), &b);
    b[2..4].copy_from_slice(&c.to_be_bytes());
    b
}

impl Gm {
    pub fn encode(&self, src: IpAddr, dst: IpAddr) -> Vec<u8> {
        let v6 = src.is_ipv6();
        let mut b;
        match self {
            Gm::Query(q) => {
                if v6 {
                    b = vec![130, 0, 0, 0];
                    let t = if q.version >= 2 { float(q.max_resp_ms, 12) } else { q.max_resp_ms.min(65535) };
                    put16(&mut b, t as u16);
                    put16(&mut b, 0);
                } else {
                    let t = q.max_resp_ms / 100;
                    b = vec![0x11, match q.version { 1 => 0, 2 => t.min(255) as u8, _ => float(t, 4) as u8 }, 0, 0];
                }
                put_ip(&mut b, q.group);
                if q.version >= if v6 { 2 } else { 3 } {
                    b.extend_from_slice(&[(q.suppress as u8) << 3 | if q.qrv > 7 { 0 } else { q.qrv }, float(q.qqi, 4) as u8]);
                    put16(&mut b, q.sources.len() as u16);
                    q.sources.iter().for_each(|s| put_ip(&mut b, *s));
                }
            }
            Gm::OldReport { version, group } => {
                b = if v6 { vec![131, 0, 0, 0, 0, 0, 0, 0] } else { vec![if *version == 1 { 0x12 } else { 0x16 }, 0, 0, 0] };
                put_ip(&mut b, *group);
            }
            Gm::Leave { group } => {
                b = if v6 { vec![132, 0, 0, 0, 0, 0, 0, 0] } else { vec![0x17, 0, 0, 0] };
                put_ip(&mut b, *group);
            }
            Gm::Report(l) => {
                b = vec![if v6 { 143 } else { 0x22 }, 0, 0, 0, 0, 0];
                put16(&mut b, l.len() as u16);
                for r in l {
                    b.extend_from_slice(&[r.ty as u8, 0]);
                    put16(&mut b, r.sources.len() as u16);
                    put_ip(&mut b, r.group);
                    r.sources.iter().for_each(|s| put_ip(&mut b, *s));
                }
            }
        }
        finish(src, dst, b)
    }

    pub fn decode(src: IpAddr, dst: IpAddr, b: &[u8]) -> Option<Gm> {
        if b.len() < 8 || checksum_ph(src, dst, ICMPV6, b.len(), b) != 0 {
            return None;
        }
        let v6 = src.is_ipv6();
        fn addr(r: &mut Reader, v6: bool) -> Option<IpAddr> {
            if v6 { r.v6() } else { r.v4() }
        }
        let mut r = Reader(&b[4..]);
        let m = match (v6, b[0]) {
            (false, 0x11) | (true, 130) => {
                let code = if v6 { r.u32()? >> 16 } else { b[1] as u32 };
                let group = addr(&mut r, v6)?;
                let long = r.len() >= 4;
                let version = match (v6, long, code) {
                    (true, l, _) => 1 + l as u8,
                    (_, true, _) => 3,
                    (_, _, 0) => 1,
                    _ => 2,
                };
                let max_resp_ms = match (v6, long) {
                    (true, true) => unfloat(code, 12),
                    (true, false) => code,
                    (_, true) => unfloat(code, 4) * 100,
                    _ => if code == 0 { 10_000 } else { code * 100 },
                };
                let mut q = Query { version, group, max_resp_ms, suppress: false, qrv: 0, qqi: 0, sources: vec![] };
                if long {
                    let f = r.u8()?;
                    q.suppress = f & 8 != 0;
                    q.qrv = f & 7;
                    q.qqi = unfloat(r.u8()? as u32, 4);
                    for _ in 0..r.u16()? {
                        q.sources.push(addr(&mut r, v6)?);
                    }
                }
                if !group.is_unspecified() && !group.is_multicast() {
                    return None;
                }
                Gm::Query(q)
            }
            (false, 0x12 | 0x16 | 0x17) | (true, 131 | 132) => {
                if v6 {
                    r.u32()?;
                }
                let group = addr(&mut r, v6)?;
                if !group.is_multicast() {
                    return None;
                }
                match b[0] {
                    0x17 | 132 => Gm::Leave { group },
                    0x16 => Gm::OldReport { version: 2, group },
                    _ => Gm::OldReport { version: 1, group },
                }
            }
            (false, 0x22) | (true, 143) => {
                r.u16()?;
                let mut l = vec![];
                for _ in 0..r.u16()? {
                    let (ty, aux, n) = (r.u8()?, r.u8()?, r.u16()?);
                    let group = addr(&mut r, v6)?;
                    let mut sources = vec![];
                    for _ in 0..n {
                        sources.push(addr(&mut r, v6)?);
                    }
                    r.take(aux as usize * 4)?;
                    // Unknown record types are to be ignored.
                    if let (Some(ty), true) = (record_type(ty), group.is_multicast()) {
                        l.push(Record { ty, group, sources });
                    }
                }
                Gm::Report(l)
            }
            _ => return None,
        };
        Some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        for v in 0..=255 {
            assert_eq!(float(unfloat(v, 4), 4), v);
        }
        for v in (0..65536).step_by(7) {
            assert_eq!(float(unfloat(v, 12), 12), v);
        }
        assert_eq!(unfloat(float(1000, 4), 4), 992);
        assert_eq!(float(1 << 30, 4), 255);
    }

    #[test]
    fn round_trips() {
        let all = |src: &str, dst: &str, g: &str, max: u8| {
            let (src, dst, g): (IpAddr, IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap(), g.parse().unwrap());
            let mut l = vec![
                Gm::OldReport { version: max - 1, group: g }, Gm::Leave { group: g },
                Gm::Report(vec![
                    Record { ty: RecordType::ToEx, group: g, sources: vec![] },
                    Record { ty: RecordType::Block, group: g, sources: vec![src, src] },
                ]),
            ];
            for version in max - 1..=max {
                let (qrv, qqi, sources) = if version == max { (2, 125, vec![src]) } else { (0, 0, vec![]) };
                l.push(Gm::Query(Query { version, group: g, max_resp_ms: 10_000, suppress: false, qrv, qqi, sources }));
            }
            for m in l {
                let b = m.encode(src, dst);
                assert_eq!(Gm::decode(src, dst, &b), Some(m));
                for n in 0..b.len() {
                    Gm::decode(src, dst, &b[..n]);
                }
            }
        };
        all("10.0.0.1", "224.0.0.1", "239.1.1.1", 3);
        all("fe80::1", "ff02::1", "ff3e::1", 2);
    }
}
