//! The layout of PDUs and their TLVs.

use igp::cksum::fletcher;
use igp::wire::{be16, be32, Rd, Wr};
use rib_api::Prefix;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub type SysId = [u8; 6];
/// A router, or with a last byte other than 0 the pseudonode of a LAN.
pub type NodeId = [u8; 7];
pub type LspId = [u8; 8];

pub const LAN_L1: u8 = 15;
pub const LAN_L2: u8 = 16;
pub const P2P: u8 = 17;
pub const LSP_L1: u8 = 18;
pub const LSP_L2: u8 = 20;
/// An LSP of level 2 that is not to be sent on (RFC 7356), and what its header says.
pub const LSP_CIRCUIT: u8 = 10;
pub const SCOPE_L2: u8 = 2;
pub const CSNP_L1: u8 = 24;
pub const CSNP_L2: u8 = 25;
pub const PSNP_L1: u8 = 26;
pub const PSNP_L2: u8 = 27;

/// Length of the common header.
pub const HDR: usize = 8;
pub const LSP_HDR: usize = 27;

pub const T_AREA: u8 = 1;
pub const T_IS_NARROW: u8 = 2;
pub const T_LAN: u8 = 6;
pub const T_PAD: u8 = 8;
pub const T_ENTRIES: u8 = 9;
pub const T_AUTH: u8 = 10;
pub const T_PURGE: u8 = 13;
pub const T_IS: u8 = 22;
pub const T_SRV6: u8 = 27;
pub const T_IP_INT: u8 = 128;
pub const T_PROTO: u8 = 129;
pub const T_IP_EXT: u8 = 130;
pub const T_ADDR4: u8 = 132;
pub const T_TE_ID: u8 = 134;
pub const T_IP: u8 = 135;
pub const T_HOST: u8 = 137;
pub const T_TE_ID6: u8 = 140;
pub const T_SPINE: u8 = 150;
pub const T_IS_MT: u8 = 222;
pub const T_MT: u8 = 229;
pub const T_ADDR6: u8 = 232;
pub const T_GLOBAL6: u8 = 233;
pub const T_IP_MT: u8 = 235;
pub const T_IP6: u8 = 236;
pub const T_IP6_MT: u8 = 237;
/// Links to other systems (RFC 9346).
pub const T_INTER_AS: u8 = 141;
pub const T_THREEWAY: u8 = 240;
pub const T_CAP: u8 = 242;

pub const NLPID4: u8 = 0xcc;
pub const NLPID6: u8 = 0x8e;

pub const MT_STD: u16 = 0;
pub const MT_V6: u16 = 2;
pub const MT_DSTSRC: u16 = 3996;

/// LSP flags.
pub const F_ATT: u8 = 0x08;
pub const F_OL: u8 = 0x04;

pub const MAX_WIDE: u32 = 0xfe00_0000;

pub fn node(s: &SysId, pn: u8) -> NodeId {
    [s[0], s[1], s[2], s[3], s[4], s[5], pn]
}
pub fn lsp_id(n: &NodeId, frag: u8) -> LspId {
    [n[0], n[1], n[2], n[3], n[4], n[5], n[6], frag]
}
pub fn sys(n: &[u8]) -> SysId {
    n[..6].try_into().unwrap_or_default()
}
pub fn node_of(l: &LspId) -> NodeId {
    l[..7].try_into().unwrap_or_default()
}

/// `1111.2222.3333`, with `.00` and `-00` for the longer ids.
pub struct Id<'a>(pub &'a [u8]);

impl fmt::Display for Id<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            match i {
                2 | 4 | 6 => write!(f, ".{b:02x}")?,
                7 => write!(f, "-{b:02x}")?,
                _ => write!(f, "{b:02x}")?,
            }
        }
        Ok(())
    }
}

/// `49.0001`.
pub struct Area<'a>(pub &'a [u8]);

impl fmt::Display for Area<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if i % 2 == 1 {
                f.write_str(".")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// The TLVs in `0`; stops at the first that does not fit.
#[derive(Clone, Copy)]
pub struct Tlvs<'a>(pub &'a [u8]);

impl<'a> Iterator for Tlvs<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let mut r = Rd(self.0);
        let t = r.u8()?;
        let n = r.u8()?;
        let v = r.take(n as usize)?;
        self.0 = r.0;
        Some((t, v))
    }
}

impl<'a> Tlvs<'a> {
    pub fn valid(mut self) -> bool {
        while self.next().is_some() {}
        self.0.is_empty()
    }
    pub fn of(self, t: u8) -> impl Iterator<Item = &'a [u8]> {
        self.filter(move |x| x.0 == t).map(|x| x.1)
    }
}

/// The start of every PDU.
pub fn header(kind: u8) -> Vec<u8> {
    let len = match kind {
        LAN_L1 | LAN_L2 => 27,
        P2P => 20,
        LSP_L1 | LSP_L2 | LSP_CIRCUIT => LSP_HDR as u8,
        CSNP_L1 | CSNP_L2 => 33,
        _ => 17,
    };
    vec![0x83, len, 1, 0, kind, 1, 0, 0]
}

/// The type of a PDU and the length of its header, if it is one we can read.
/// Why PDUs are refused, as far as it is counted.
pub const E_VERSION: &str = "not IS-IS version 1";
pub const E_ID_LEN: &str = "wrong length of system ids";
pub const E_MAX_AREA: &str = "wrong maximum of area addresses";
pub const E_NO_AUTH: &str = "no authentication";
pub const E_AUTH_TYPE: &str = "authentication type mismatch";
pub const E_DIGEST: &str = "wrong digest";
pub const E_PASSWORD: &str = "wrong password";
pub const E_CHECKSUM: &str = "wrong LSP checksum";
pub const E_AREA: &str = "area mismatch";
pub const E_NO_AREA: &str = "no area addresses";

pub fn check_header(p: &[u8]) -> Result<(u8, usize), &'static str> {
    if p.len() < 17 {
        return Err("too short");
    }
    let kind = p[4] & 0x1f;
    if p[0] != 0x83 || p[2] != 1 || p[5] != 1 {
        return Err(E_VERSION);
    }
    if p[3] != 0 && p[3] != 6 {
        return Err(E_ID_LEN);
    }
    let want = match kind {
        LAN_L1 | LAN_L2 | P2P | LSP_L1 | LSP_L2 | LSP_CIRCUIT | CSNP_L1 | CSNP_L2 | PSNP_L1 | PSNP_L2 => header(kind)[1] as usize,
        _ => return Err("unknown PDU type"),
    };
    if p[1] as usize != want || p.len() < want {
        return Err("wrong header length");
    }
    if matches!(kind, LAN_L1 | LAN_L2 | P2P) && p[7] != 0 && p[7] != 3 {
        return Err(E_MAX_AREA);
    }
    Ok((kind, want))
}

/// Where a PDU has its own length.
pub fn len_at(kind: u8) -> usize {
    match kind {
        LAN_L1 | LAN_L2 | P2P => 17,
        _ => 8,
    }
}

pub fn put_tlv(b: &mut Vec<u8>, t: u8, v: &[u8]) {
    for c in v.chunks(255) {
        b.p8(t);
        b.p8(c.len() as u8);
        b.put(c);
    }
}

/// TLVs of type `t` with as many of the entries as fit into each. Every TLV
/// starts with `head`.
pub fn put_list(b: &mut Vec<u8>, t: u8, head: &[u8], entries: impl IntoIterator<Item = impl AsRef<[u8]>>) {
    let mut at = None;
    for e in entries {
        let e = e.as_ref();
        let i = match at {
            Some(i) if b[i] as usize + e.len() <= 255 => i,
            _ => {
                b.p8(t);
                b.p8(head.len() as u8);
                b.put(head);
                b.len() - head.len() - 1
            }
        };
        b.put(e);
        b[i] += e.len() as u8;
        at = Some(i);
    }
}

// ---- reachability ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsReach<'a> {
    pub mt: u16,
    pub node: NodeId,
    pub metric: u32,
    pub subs: &'a [u8],
    pub narrow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpReach<'a> {
    pub mt: u16,
    pub prefix: Prefix,
    pub metric: u32,
    pub down: bool,
    pub external: bool,
    pub subs: &'a [u8],
    pub narrow: bool,
}

/// The topology that a TLV is about, and the rest of it.
fn mt_head(t: u8, v: &[u8]) -> Option<(u16, &[u8])> {
    let mut r = Rd(v);
    let mt = if matches!(t, T_IS_MT | T_IP_MT | T_IP6_MT | T_SRV6) { r.u16()? & 0xfff } else { MT_STD };
    Some((mt, r.0))
}

/// Neighbours in a TLV; nothing if it is of another kind.
pub fn is_reach<'a>(t: u8, v: &'a [u8], mut f: impl FnMut(IsReach<'a>)) -> Option<()> {
    match t {
        T_IS | T_IS_MT => {
            let (mt, v) = mt_head(t, v)?;
            let mut r = Rd(v);
            while !r.is_empty() {
                let node = r.arr()?;
                let metric = r.u24()?;
                let n = r.u8()?;
                f(IsReach { mt, node, metric, subs: r.take(n as usize)?, narrow: false });
            }
        }
        T_IS_NARROW => {
            let mut r = Rd(v);
            r.u8()?;
            while !r.is_empty() {
                let m = r.arr::<4>()?;
                f(IsReach { mt: MT_STD, node: r.arr()?, metric: m[0] as u32 & 0x3f, subs: &[], narrow: true });
            }
        }
        _ => {}
    }
    Some(())
}

/// An entry about a link to another system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterAs<'a> {
    /// Of the router here.
    pub router: Ipv4Addr,
    pub metric: u32,
    /// For the whole domain, not only for the area.
    pub domain: bool,
    /// Comes from level 2.
    pub down: bool,
    pub subs: &'a [u8],
}

/// Those in the TLVs of one LSP, or of several.
pub fn inter_as<'a>(tlvs: impl Iterator<Item = (u8, &'a [u8])>, mut f: impl FnMut(InterAs<'a>)) {
    for (_, v) in tlvs.filter(|t| t.0 == T_INTER_AS) {
        let mut r = Rd(v);
        while let (Some(router), Some(metric), Some(flags)) = (r.u32(), r.u24(), r.u8()) {
            let Some(subs) = r.u8().and_then(|n| r.take(n as usize)) else { break };
            // RFC 9346, 3.4.4
            if router != 0 || Tlvs(subs).of(45).next().is_some() {
                f(InterAs { router: router.into(), metric, domain: flags & 0x80 != 0, down: flags & 0x40 != 0, subs });
            }
        }
    }
}

impl InterAs<'_> {
    pub fn entry(&self) -> Vec<u8> {
        let mut b = self.router.octets().to_vec();
        b.p24(self.metric);
        b.p8((self.domain as u8) << 7 | (self.down as u8) << 6);
        b.p8(self.subs.len() as u8);
        b.put(self.subs);
        b
    }
}

pub fn ip_reach<'a>(t: u8, v: &'a [u8], mut f: impl FnMut(IpReach<'a>)) -> Option<()> {
    match t {
        T_IP | T_IP_MT => {
            let (mt, v) = mt_head(t, v)?;
            let mut r = Rd(v);
            while !r.is_empty() {
                let metric = r.u32()?;
                let c = r.u8()?;
                let len = c & 0x3f;
                if len > 32 {
                    return None;
                }
                let mut a = [0; 4];
                let n = (len as usize).div_ceil(8);
                a[..n].copy_from_slice(r.take(n)?);
                let subs = if c & 0x40 != 0 {
                    let n = r.u8()?;
                    r.take(n as usize)?
                } else {
                    &[]
                };
                f(IpReach { mt, prefix: Prefix::v4(u32::from_be_bytes(a), len), metric, down: c & 0x80 != 0, external: false, subs, narrow: false });
            }
        }
        T_IP6 | T_IP6_MT => {
            let (mt, v) = mt_head(t, v)?;
            let mut r = Rd(v);
            while !r.is_empty() {
                let metric = r.u32()?;
                let c = r.u8()?;
                let len = r.u8()?;
                if len > 128 {
                    return None;
                }
                let mut a = [0; 16];
                let n = (len as usize).div_ceil(8);
                a[..n].copy_from_slice(r.take(n)?);
                let subs = if c & 0x20 != 0 {
                    let n = r.u8()?;
                    r.take(n as usize)?
                } else {
                    &[]
                };
                let prefix = Prefix::v6(u128::from_be_bytes(a), len);
                f(IpReach { mt, prefix, metric, down: c & 0x80 != 0, external: c & 0x40 != 0, subs, narrow: false });
            }
        }
        T_IP_INT | T_IP_EXT => {
            let mut r = Rd(v);
            while !r.is_empty() {
                let m = r.arr::<4>()?;
                let a = r.u32()?;
                let mask = r.u32()?;
                let len = mask.leading_ones();
                if mask.count_ones() == len {
                    let prefix = Prefix::v4(a, len as u8);
                    f(IpReach { mt: MT_STD, prefix, metric: m[0] as u32 & 0x3f, down: m[0] & 0x80 != 0, external: t == T_IP_EXT, subs: &[], narrow: true });
                }
            }
        }
        _ => {}
    }
    Some(())
}

pub fn put_prefix(b: &mut Vec<u8>, p: &Prefix) {
    let n = (p.len() as usize).div_ceil(8);
    match p.addr() {
        std::net::IpAddr::V4(a) => b.put(&a.octets()[..n]),
        std::net::IpAddr::V6(a) => b.put(&a.octets()[..n]),
    }
}

/// An entry of the TLVs 135, 235, 236 or 237.
pub fn ip_entry(p: &Prefix, metric: u32, external: bool, subs: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    b.p32(metric);
    if p.is_ipv6() {
        b.p8(if external { 0x40 } else { 0 } | if subs.is_empty() { 0 } else { 0x20 });
        b.p8(p.len());
    } else {
        b.p8(p.len() | if subs.is_empty() { 0 } else { 0x40 });
    }
    put_prefix(&mut b, p);
    if !subs.is_empty() {
        b.p8(subs.len() as u8);
        b.put(subs);
    }
    b
}

/// An entry of the TLVs 22 and 222.
pub fn is_entry(n: &NodeId, metric: u32, subs: &[u8]) -> Vec<u8> {
    let mut b = n.to_vec();
    b.p24(metric);
    b.p8(subs.len() as u8);
    b.put(subs);
    b
}

// ---- link state PDUs ----

/// Reads the fields of a whole LSP.
#[derive(Clone, Copy)]
pub struct LspView<'a>(pub &'a [u8]);

impl<'a> LspView<'a> {
    pub fn lifetime(&self) -> u16 {
        be16(self.0, 10)
    }
    pub fn id(&self) -> LspId {
        self.0[12..20].try_into().unwrap_or_default()
    }
    pub fn seq(&self) -> u32 {
        be32(self.0, 20)
    }
    pub fn cksum(&self) -> u16 {
        be16(self.0, 24)
    }
    pub fn flags(&self) -> u8 {
        self.0[26]
    }
    pub fn tlvs(&self) -> Tlvs<'a> {
        Tlvs(&self.0[LSP_HDR..])
    }
}

/// An LSP ready to send, but for its lifetime.
pub fn build_lsp(level: u8, id: &LspId, seq: u32, lifetime: u16, flags: u8, tlvs: &[u8], auth: &Password) -> Vec<u8> {
    let mut b = header(if level == 1 { LSP_L1 } else { LSP_L2 });
    b.p16(0);
    b.p16(0);
    b.put(id);
    b.p32(seq);
    b.p16(0);
    b.p8(flags);
    let at = auth.put(&mut b);
    b.put(tlvs);
    let n = b.len() as u16;
    b[8..10].copy_from_slice(&n.to_be_bytes());
    // The digest does not cover lifetime and checksum.
    auth.seal(&mut b, at);
    let c = fletcher(&b[12..], 12);
    b[24..26].copy_from_slice(&c.to_be_bytes());
    b[10..12].copy_from_slice(&lifetime.to_be_bytes());
    b
}

/// An entry of a sequence number PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub lifetime: u16,
    pub id: LspId,
    pub seq: u32,
    pub cksum: u16,
}

impl Entry {
    pub fn bytes(&self) -> [u8; 16] {
        let mut b = [0; 16];
        b[..2].copy_from_slice(&self.lifetime.to_be_bytes());
        b[2..10].copy_from_slice(&self.id);
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14..].copy_from_slice(&self.cksum.to_be_bytes());
        b
    }
}

pub fn entries(t: Tlvs) -> Vec<Entry> {
    t.of(T_ENTRIES)
        .flat_map(|v| v.chunks_exact(16))
        .map(|b| Entry { lifetime: be16(b, 0), id: b[2..10].try_into().unwrap_or_default(), seq: be32(b, 10), cksum: be16(b, 14) })
        .collect()
}

// ---- hellos ----

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreeWay {
    /// 0 up, 1 initializing, 2 down.
    pub state: u8,
    pub circuit: u32,
    pub neighbor: Option<(SysId, u32)>,
}

/// What a hello says about its sender.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Hello {
    pub areas: Vec<Vec<u8>>,
    pub protos: Vec<u8>,
    pub macs: Vec<[u8; 6]>,
    pub addrs4: Vec<Ipv4Addr>,
    pub addrs6: Vec<Ipv6Addr>,
    pub globals6: Vec<Ipv6Addr>,
    /// Topologies, if it takes part in multi-topology routing.
    pub mt: Option<Vec<u16>>,
    pub threeway: Option<ThreeWay>,
}

pub fn areas(v: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Rd(v);
    let mut out = vec![];
    while !r.is_empty() {
        let n = r.u8()?;
        out.push(r.take(n as usize)?.to_vec());
    }
    Some(out)
}

pub fn hello(t: Tlvs) -> Option<Hello> {
    let mut h = Hello::default();
    for (t, v) in t {
        let mut r = Rd(v);
        match t {
            T_AREA => h.areas.extend(areas(v)?),
            T_PROTO => h.protos.extend(v),
            T_LAN => h.macs.extend(v.chunks_exact(6).filter_map(|c| <[u8; 6]>::try_from(c).ok())),
            T_ADDR4 => h.addrs4.extend(v.chunks_exact(4).map(|c| Ipv4Addr::from(be32(c, 0)))),
            T_ADDR6 | T_GLOBAL6 => {
                let to = if t == T_ADDR6 { &mut h.addrs6 } else { &mut h.globals6 };
                while let Some(a) = r.u128() {
                    to.push(a.into());
                }
            }
            T_MT => h.mt.get_or_insert_with(Vec::new).extend(v.chunks_exact(2).map(|c| be16(c, 0) & 0xfff)),
            T_THREEWAY => {
                let state = r.u8()?;
                let circuit = r.u32().unwrap_or(0);
                let neighbor = r.arr().map(|s| (s, r.u32().unwrap_or(0)));
                h.threeway = Some(ThreeWay { state, circuit, neighbor });
            }
            _ => {}
        }
    }
    Some(h)
}

// ---- authentication ----

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Password {
    #[default]
    None,
    Clear(String),
    Md5(String),
}

impl Password {
    /// Adds the TLV; returns where its digest goes.
    pub fn put(&self, b: &mut Vec<u8>) -> usize {
        match self {
            Password::None => {}
            Password::Clear(p) => {
                b.put(&[T_AUTH, p.len() as u8 + 1, 1]);
                b.put(p.as_bytes());
            }
            Password::Md5(_) => {
                b.put(&[T_AUTH, 17, 54]);
                b.put(&[0; 16]);
            }
        }
        b.len().saturating_sub(16)
    }
    pub fn len(&self) -> usize {
        match self {
            Password::None => 0,
            Password::Clear(p) => 3 + p.len(),
            Password::Md5(_) => 19,
        }
    }
    pub fn is_empty(&self) -> bool {
        *self == Password::None
    }
    /// Fills in the digest over the finished PDU.
    pub fn seal(&self, b: &mut [u8], at: usize) {
        if let Password::Md5(k) = self {
            let d = igp::auth::Algo::Md5.mac(k.as_bytes(), &[b]);
            b[at..at + 16].copy_from_slice(&d);
        }
    }
    /// Checks a received PDU, of which `at` is the start of the TLVs.
    pub fn check(&self, pdu: &[u8], at: usize, is_lsp: bool) -> Result<(), &'static str> {
        if self.is_empty() {
            // FRR: a PDU with authentication is accepted by those without.
            return Ok(());
        }
        let mut t = Tlvs(&pdu[at..]);
        let v = loop {
            let left = t.0.len();
            match t.next() {
                Some((T_AUTH, v)) => break (pdu.len() - left + 2, v),
                Some(_) => {}
                None => return Err(E_NO_AUTH),
            }
        };
        match (self, v.1) {
            (Password::Clear(p), [1, x @ ..]) if x == p.as_bytes() => Ok(()),
            (Password::Md5(k), [54, d @ ..]) if d.len() == 16 => {
                let mut c = pdu.to_vec();
                c[v.0 + 1..v.0 + 17].fill(0);
                if is_lsp {
                    c[10..12].fill(0);
                    c[24..26].fill(0);
                }
                let want = igp::auth::Algo::Md5.mac(k.as_bytes(), &[&c]);
                if want.iter().zip(d).fold(0, |a, (x, y)| a | (x ^ y)) == 0 { Ok(()) } else { Err(E_DIGEST) }
            }
            (Password::Clear(_), [1, ..]) => Err(E_PASSWORD),
            _ => Err(E_AUTH_TYPE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use igp::cksum::fletcher_ok;

    #[test]
    fn lsp_round_trip() {
        let n = [1, 2, 3, 4, 5, 6, 0];
        let mut t = vec![];
        let ps: Vec<Prefix> = (0..100u32).map(|i| Prefix::v4(0x0a00_0000 + (i << 8), 24)).collect();
        put_list(&mut t, T_IP, &[], ps.iter().map(|p| ip_entry(p, 77, false, &[])));
        put_list(&mut t, T_IS_MT, &[0, 2], [is_entry(&n, 10, &[]), is_entry(&n, 11, &[3, 1, 9])]);
        put_list(&mut t, T_IP6, &[], [ip_entry(&"2001:db8::/33".parse().unwrap(), 5, true, &[1, 0])]);
        for a in [Password::None, Password::Clear("abc".into()), Password::Md5("abc".into())] {
            let p = build_lsp(2, &lsp_id(&n, 3), 9, 1200, 3, &t, &a);
            assert!(fletcher_ok(&p[12..]));
            assert_eq!(check_header(&p), Ok((LSP_L2, LSP_HDR)));
            assert_eq!(a.check(&p, LSP_HDR, true), Ok(()));
            if !a.is_empty() {
                assert!(Password::Md5("abd".into()).check(&p, LSP_HDR, true).is_err());
            }
            let v = LspView(&p);
            assert_eq!((v.seq(), v.lifetime(), v.id()[7], v.tlvs().valid()), (9, 1200, 3, true));
            let (mut got, mut is) = (vec![], vec![]);
            for (t, b) in v.tlvs() {
                ip_reach(t, b, |r| got.push(r)).unwrap();
                is_reach(t, b, |r| is.push((r.mt, r.metric, r.subs.len()))).unwrap();
            }
            assert_eq!(got.len(), 101);
            assert_eq!(got.iter().take(100).map(|r| r.prefix).collect::<Vec<_>>(), ps);
            assert_eq!((got[100].prefix.to_string(), got[100].external, got[100].subs), ("2001:db8::/33".into(), true, &[1u8, 0][..]));
            assert_eq!(is, [(2, 10, 0), (2, 11, 3)]);
        }
    }

    #[test]
    fn garbage_is_no_danger() {
        let mut r = igp::timer::Rng::new(5);
        for _ in 0..20_000 {
            let b: Vec<u8> = (0..r.u32() % 80).map(|_| r.u32() as u8).collect();
            let t = r.u32() as u8;
            let _ = ip_reach(t, &b, |_| {});
            let _ = is_reach(t, &b, |_| {});
            let _ = hello(Tlvs(&b));
            let _ = check_header(&b);
        }
    }
}
