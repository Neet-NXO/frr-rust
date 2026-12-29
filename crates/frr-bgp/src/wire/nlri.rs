//! Address families, prefixes and NLRI encoding.

use super::Rd;
use crate::text;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[repr(u8)]
pub enum Family {
    V4Unicast,
    V6Unicast,
    V4Multicast,
    V6Multicast,
    V4Labeled,
    V6Labeled,
    V4Vpn,
    V6Vpn,
    Evpn,
    V4Flowspec,
    V6Flowspec,
    V4VpnFlowspec,
    V6VpnFlowspec,
    LinkState,
}
use Family::*;

pub const FAMILIES: [Family; 14] = [
    V4Unicast, V6Unicast, V4Multicast, V6Multicast, V4Labeled, V6Labeled, V4Vpn, V6Vpn, Evpn, V4Flowspec,
    V6Flowspec, V4VpnFlowspec, V6VpnFlowspec, LinkState,
];
pub const NFAM: usize = FAMILIES.len();

/// As its numbers in messages.
impl Serialize for Family {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.afi_safi().serialize(s)
    }
}
impl<'a> Deserialize<'a> for Family {
    fn deserialize<D: serde::Deserializer<'a>>(d: D) -> Result<Family, D::Error> {
        let (a, s) = Deserialize::deserialize(d)?;
        Family::from_afi_safi(a, s).ok_or_else(|| serde::de::Error::custom(format!("unknown address family {a}/{s}")))
    }
}

impl Family {
    pub fn afi_safi(self) -> (u16, u8) {
        match self {
            V4Unicast => (1, 1),
            V6Unicast => (2, 1),
            V4Multicast => (1, 2),
            V6Multicast => (2, 2),
            V4Labeled => (1, 4),
            V6Labeled => (2, 4),
            V4Vpn => (1, 128),
            V6Vpn => (2, 128),
            Evpn => (25, 70),
            V4Flowspec => (1, 133),
            V6Flowspec => (2, 133),
            V4VpnFlowspec => (1, 134),
            V6VpnFlowspec => (2, 134),
            LinkState => (16388, 71),
        }
    }
    pub fn from_afi_safi(afi: u16, safi: u8) -> Option<Family> {
        FAMILIES.iter().copied().find(|f| f.afi_safi() == (afi, safi))
    }
    pub fn name(self) -> &'static str {
        match self {
            V4Unicast => "ipv4 unicast",
            V6Unicast => "ipv6 unicast",
            V4Multicast => "ipv4 multicast",
            V6Multicast => "ipv6 multicast",
            V4Labeled => "ipv4 labeled-unicast",
            V6Labeled => "ipv6 labeled-unicast",
            V4Vpn => "ipv4 vpn",
            V6Vpn => "ipv6 vpn",
            Evpn => "l2vpn evpn",
            V4Flowspec => "ipv4 flowspec",
            V6Flowspec => "ipv6 flowspec",
            V4VpnFlowspec => "ipv4 vpn-flowspec",
            V6VpnFlowspec => "ipv6 vpn-flowspec",
            LinkState => "link-state link-state",
        }
    }
    pub fn kind(self) -> Kind {
        match self {
            V4Unicast | V4Multicast | V4Labeled => Kind::V4,
            V6Unicast | V6Multicast | V6Labeled => Kind::V6,
            _ => Kind::Raw,
        }
    }
    pub fn labeled(self) -> bool {
        matches!(self, V4Labeled | V6Labeled | V4Vpn | V6Vpn)
    }
    /// The family whose table holds the routes: labeled unicast routes compete
    /// with unlabeled ones.
    pub fn table(self) -> Family {
        match self {
            V4Labeled => V4Unicast,
            V6Labeled => V6Unicast,
            f => f,
        }
    }
    pub fn vpn(self) -> bool {
        matches!(self, V4Vpn | V6Vpn)
    }
    pub fn flowspec(self) -> bool {
        matches!(self, V4Flowspec | V6Flowspec | V4VpnFlowspec | V6VpnFlowspec)
    }
    pub fn max_plen(self) -> u8 {
        if self.afi_safi().0 == 1 { 32 } else { 128 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    V4,
    V6,
    Raw,
}

/// RIB key. Raw holds the canonical key bytes of the non-IP families:
/// VPN: RD(8) | prefix length | prefix bytes; others: the NLRI itself.
#[derive(Clone, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Key {
    V4([u8; 4], u8),
    V6([u8; 16], u8),
    Raw(Box<[u8]>),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Nlri {
    pub key: Key,
    pub path_id: u32,
    /// 24-bit label field as on the wire (label, TC, BoS); 0 = none.
    pub label: u32,
}

pub fn mask4(a: [u8; 4], len: u8) -> [u8; 4] {
    let m = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
    (u32::from_be_bytes(a) & m).to_be_bytes()
}
pub fn mask6(a: [u8; 16], len: u8) -> [u8; 16] {
    let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
    (u128::from_be_bytes(a) & m).to_be_bytes()
}

/// An IPv4 or IPv6 prefix with host bits cleared.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        let addr = match addr {
            IpAddr::V4(a) if len <= 32 => IpAddr::V4(mask4(a.octets(), len).into()),
            IpAddr::V6(a) if len <= 128 => IpAddr::V6(mask6(a.octets(), len).into()),
            _ => return None,
        };
        Some(Prefix { addr, len })
    }
    pub fn host(addr: IpAddr) -> Prefix {
        Prefix { addr, len: if addr.is_ipv4() { 32 } else { 128 } }
    }
    pub fn contains(&self, o: &Prefix) -> bool {
        o.len >= self.len && self.contains_addr(o.addr)
    }
    pub fn contains_addr(&self, a: IpAddr) -> bool {
        match (self.addr, a) {
            (IpAddr::V4(p), IpAddr::V4(a)) => mask4(a.octets(), self.len) == p.octets(),
            (IpAddr::V6(p), IpAddr::V6(a)) => mask6(a.octets(), self.len) == p.octets(),
            _ => false,
        }
    }
    /// What is left without a part of it, in as few prefixes as possible.
    pub fn without(&self, o: &Prefix) -> Vec<Prefix> {
        if o.contains(self) {
            return vec![];
        }
        if !self.contains(o) {
            return vec![*self];
        }
        // The other half at each length on the way.
        let other = |len: u8| {
            let (byte, bit) = ((len as usize - 1) / 8, 0x80 >> ((len - 1) % 8));
            let addr = match o.addr {
                IpAddr::V4(a) => {
                    let mut b = a.octets();
                    b[byte] ^= bit;
                    b.into()
                }
                IpAddr::V6(a) => {
                    let mut b = a.octets();
                    b[byte] ^= bit;
                    b.into()
                }
            };
            Prefix::new(addr, len)
        };
        (self.len + 1..=o.len).filter_map(other).collect()
    }
    pub fn key(&self) -> Key {
        match self.addr {
            IpAddr::V4(a) => Key::V4(a.octets(), self.len),
            IpAddr::V6(a) => Key::V6(a.octets(), self.len),
        }
    }
}

impl std::str::FromStr for Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid prefix '{s}'");
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().map_err(|_| bad())?)),
            None => (s, None),
        };
        let a: IpAddr = a.parse().map_err(|_| bad())?;
        Prefix::new(a, l.unwrap_or(if a.is_ipv4() { 32 } else { 128 })).ok_or_else(bad)
    }
}
impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// Route distinguisher, 8 octets as on the wire.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct RouteDist(pub [u8; 8]);

impl std::fmt::Display for RouteDist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = self.0;
        let hi = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        match u16::from_be_bytes([b[0], b[1]]) {
            0 => write!(f, "{}:{}", u16::from_be_bytes([b[2], b[3]]), u32::from_be_bytes([b[4], b[5], b[6], b[7]])),
            1 => write!(f, "{}:{}", Ipv4Addr::from(hi), u16::from_be_bytes([b[6], b[7]])),
            2 => write!(f, "{}:{}", hi, u16::from_be_bytes([b[6], b[7]])),
            _ => write!(f, "{b:02x?}"),
        }
    }
}

/// Parse `ASN:nn` / `a.b.c.d:nn` to the 6-octet administrator:value form
/// shared by route distinguishers and route targets; returns (type, bytes).
pub fn parse_asn_nn(s: &str) -> Option<(u8, [u8; 6])> {
    let (a, n) = s.rsplit_once(':')?;
    let mut o = [0u8; 6];
    if let Ok(ip) = a.parse::<Ipv4Addr>() {
        o[..4].copy_from_slice(&ip.octets());
        o[4..].copy_from_slice(&n.parse::<u16>().ok()?.to_be_bytes());
        return Some((1, o));
    }
    let asn = a.parse().ok().or_else(|| crate::config::parse_as(a))?;
    if let Ok(a2) = u16::try_from(asn) {
        o[..2].copy_from_slice(&a2.to_be_bytes());
        o[2..].copy_from_slice(&n.parse::<u32>().ok()?.to_be_bytes());
        Some((0, o))
    } else {
        o[..4].copy_from_slice(&asn.to_be_bytes());
        o[4..].copy_from_slice(&n.parse::<u16>().ok()?.to_be_bytes());
        Some((2, o))
    }
}

impl std::str::FromStr for RouteDist {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        // The type can be in front.
        let (typ, rest) = match s.split_once(':') {
            Some((t @ ("0" | "1" | "2"), r)) if r.contains(':') => (t.parse().ok(), r),
            _ => (None, s),
        };
        let (t, b) = parse_asn_nn(rest).filter(|p| typ.is_none_or(|t: u8| t == p.0)).ok_or_else(|| format!("invalid RD '{s}'"))?;
        let mut o = [0u8; 8];
        o[1] = t;
        o[2..].copy_from_slice(&b);
        Ok(RouteDist(o))
    }
}

/// Build the RIB key of a VPN route.
pub fn vpn_key(rd: RouteDist, p: &Prefix) -> Key {
    let mut v = Vec::with_capacity(26);
    v.extend_from_slice(&rd.0);
    v.push(p.len);
    let n = (p.len as usize).div_ceil(8);
    match p.addr {
        IpAddr::V4(a) => v.extend_from_slice(&a.octets()[..n]),
        IpAddr::V6(a) => v.extend_from_slice(&a.octets()[..n]),
    }
    Key::Raw(v.into())
}

pub fn vpn_key_split(fam: Family, k: &[u8]) -> Option<(RouteDist, Prefix)> {
    let rd = RouteDist(k.get(..8)?.try_into().ok()?);
    let len = *k.get(8)?;
    let b = &k[9..];
    let addr: IpAddr = if fam.max_plen() == 32 {
        let mut a = [0u8; 4];
        a.get_mut(..b.len())?.copy_from_slice(b);
        Ipv4Addr::from(a).into()
    } else {
        let mut a = [0u8; 16];
        a.get_mut(..b.len())?.copy_from_slice(b);
        Ipv6Addr::from(a).into()
    };
    Some((rd, Prefix::new(addr, len)?))
}

/// Key part of an EVPN NLRI: ESI (type 2/5), gateway and labels are not
/// part of the route key (RFC 7432 7.x, RFC 9136 3.1).
pub fn evpn_key(raw: &[u8]) -> Box<[u8]> {
    let b = raw.get(2..).unwrap_or(&[]);
    let mut k = vec![raw.first().copied().unwrap_or(0)];
    match k[0] {
        // RD, ESI, tag | label
        1 if b.len() >= 22 => k.extend_from_slice(&b[..22]),
        // RD | ESI | tag, mac len, mac, ip len, ip | labels
        2 if b.len() >= 30 => {
            k.extend_from_slice(&b[..8]);
            let ip = b[29] as usize / 8;
            k.extend_from_slice(&b[18..(30 + ip).min(b.len())]);
        }
        // RD | ESI | tag, plen, prefix | gw, label
        5 if b.len() == 34 || b.len() == 58 => {
            k.extend_from_slice(&b[..8]);
            let ip = if b.len() == 34 { 4 } else { 16 };
            k.extend_from_slice(&b[18..23 + ip]);
        }
        _ => k.extend_from_slice(b),
    }
    k.into()
}

/// The host of a MAC/IP route or the prefix of a prefix route, from its key.
pub fn evpn_prefix(k: &[u8]) -> Option<Prefix> {
    let addr = |b: &[u8]| match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).unwrap())),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).unwrap())),
        _ => None,
    };
    match k.first()? {
        2 => addr(k.get(21..)?).map(Prefix::host),
        5 => Prefix::new(addr(k.get(14..)?)?, *k.get(13)?),
        _ => None,
    }
}

/// Parse a run of NLRI. `None` = malformed.
pub fn parse(fam: Family, addpath: bool, withdraw: bool, data: &[u8], mut f: impl FnMut(Nlri)) -> Option<()> {
    let mut r = Rd(data);
    let kind = fam.kind();
    while !r.is_empty() {
        let path_id = if addpath { r.u32()? } else { 0 };
        let mut label = 0;
        let key = match fam {
            Evpn => {
                let whole = r.0;
                let _t = r.u8()?;
                let l = r.u8()? as usize;
                r.take(l)?;
                Key::Raw(whole[..2 + l].into())
            }
            LinkState => {
                let whole = r.0;
                r.u16()?;
                let l = r.u16()? as usize;
                r.take(l)?;
                Key::Raw(whole[..4 + l].into())
            }
            _ if fam.flowspec() => {
                let mut l = r.u8()? as usize;
                if l >= 0xf0 {
                    l = (l & 0xf) << 8 | r.u8()? as usize;
                }
                let b = r.take(l)?;
                if matches!(fam, V4Flowspec | V6Flowspec) {
                    crate::engine::flow::parse(b, fam == V6Flowspec)?;
                }
                Key::Raw(b.into())
            }
            _ => {
                let mut bits = r.u8()? as usize;
                if fam.labeled() {
                    let mut first = true;
                    loop {
                        let b = r.take(3)?;
                        bits = bits.checked_sub(24)?;
                        let l = u32::from_be_bytes([0, b[0], b[1], b[2]]);
                        if first {
                            label = l;
                            first = false;
                        }
                        // Withdraw compatibility values terminate the stack.
                        if l & 1 == 1 || (withdraw && (l == 0x800000 || l == 0)) {
                            break;
                        }
                    }
                }
                let mut rd = None;
                if fam.vpn() {
                    bits = bits.checked_sub(64)?;
                    rd = Some(r.take(8)?);
                }
                let max = fam.max_plen() as usize;
                if bits > max {
                    return None;
                }
                let b = r.take(bits.div_ceil(8))?;
                match (rd, kind) {
                    (None, Kind::V4) => {
                        let mut a = [0u8; 4];
                        a[..b.len()].copy_from_slice(b);
                        Key::V4(mask4(a, bits as u8), bits as u8)
                    }
                    (None, _) => {
                        let mut a = [0u8; 16];
                        a[..b.len()].copy_from_slice(b);
                        Key::V6(mask6(a, bits as u8), bits as u8)
                    }
                    (Some(rd), _) => {
                        let mut v = Vec::with_capacity(9 + b.len());
                        v.extend_from_slice(rd);
                        v.push(bits as u8);
                        v.extend_from_slice(b);
                        if bits % 8 != 0 {
                            *v.last_mut().unwrap() &= 0xffu8 << (8 - bits % 8);
                        }
                        Key::Raw(v.into())
                    }
                }
            }
        };
        f(Nlri { key, path_id, label });
    }
    Some(())
}

/// Borrowed key, so that RIB storage does not need to build `Key`s.
#[derive(Clone, Copy, Debug)]
pub enum KeyRef<'a> {
    V4([u8; 4], u8),
    V6(&'a [u8; 16], u8),
    Raw(&'a [u8]),
}

impl Key {
    pub fn as_ref(&self) -> KeyRef<'_> {
        match self {
            Key::V4(a, l) => KeyRef::V4(*a, *l),
            Key::V6(a, l) => KeyRef::V6(a, *l),
            Key::Raw(b) => KeyRef::Raw(b),
        }
    }
}

impl KeyRef<'_> {
    pub fn to_key(self) -> Key {
        match self {
            KeyRef::V4(a, l) => Key::V4(a, l),
            KeyRef::V6(a, l) => Key::V6(*a, l),
            KeyRef::Raw(b) => Key::Raw(b.into()),
        }
    }
    /// IP prefix of unicast-like and VPN keys.
    pub fn prefix(self, fam: Family) -> Option<Prefix> {
        match self {
            KeyRef::V4(a, len) => Some(Prefix { addr: IpAddr::V4(a.into()), len }),
            KeyRef::V6(a, len) => Some(Prefix { addr: IpAddr::V6((*a).into()), len }),
            KeyRef::Raw(b) if fam.vpn() => vpn_key_split(fam, b).map(|x| x.1),
            _ => None,
        }
    }
    /// Append what `display` returns.
    pub fn put(self, o: &mut String, fam: Family) {
        let len = match self {
            KeyRef::V4(a, len) => {
                text::octets(o, a);
                len
            }
            KeyRef::V6(a, len) => {
                text::address(o, IpAddr::from(*a));
                len
            }
            _ => return o.push_str(&self.display(fam)),
        };
        o.push('/');
        text::number(o, len.into());
    }
    pub fn display(self, fam: Family) -> String {
        match self {
            KeyRef::Raw(b) if fam.vpn() => match vpn_key_split(fam, b) {
                Some((rd, p)) => format!("{rd}:{p}"),
                None => format!("{b:02x?}"),
            },
            KeyRef::Raw(b) if fam == Evpn => evpn_display(b),
            KeyRef::Raw(b) if matches!(fam, V4Flowspec | V6Flowspec) => crate::engine::flow::text(b, fam == V6Flowspec),
            KeyRef::Raw(b) if fam == LinkState => super::ls::name(b),
            KeyRef::Raw(b) => {
                let mut s = String::from("0x");
                for x in b {
                    s.push_str(&format!("{x:02x}"));
                }
                s
            }
            k => k.prefix(fam).map(|p| p.to_string()).unwrap_or_default(),
        }
    }
}

/// Octets in hex, separated by colons.
pub fn octets(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn evpn_display(k: &[u8]) -> String {
    if k.get(1).is_some_and(|l| *l as usize + 2 == k.len()) && k.len() > 2 {
        return evpn_display(&evpn_key(k)); // as received
    }
    let ip = |b: &[u8]| -> String {
        match b.len() {
            4 => Ipv4Addr::from(<[u8; 4]>::try_from(b).unwrap()).to_string(),
            16 => Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap()).to_string(),
            _ => String::new(),
        }
    };
    let rd = k.get(1..9).map(|b| RouteDist(b.try_into().unwrap()).to_string()).unwrap_or_default();
    let tag = |o: usize| k.get(o..o + 4).map_or(0, |b| u32::from_be_bytes(b.try_into().unwrap()));
    match k.first() {
        Some(2) if k.len() >= 21 => {
            let m: Vec<String> = k[14..20].iter().map(|b| format!("{b:02x}")).collect();
            let host = if k[20] == 0 { String::new() } else { format!(":[{}]:[{}]", k[20], ip(&k[21..])) };
            format!("{rd}:[2]:[{}]:[48]:[{}]{host}", tag(9), m.join(":"))
        }
        Some(3) if k.len() >= 14 => format!("{rd}:[3]:[{}]:[{}]:[{}]", tag(9), k[13], ip(&k[14..])),
        Some(5) if k.len() >= 14 => format!("{rd}:[5]:[{}]:[{}]:[{}]", tag(9), k[13], ip(&k[14..])),
        Some(1) if k.len() == 23 => format!("{rd}:[1]:[{}]:[{}]:[32]:[0.0.0.0]:[0]", tag(19), octets(&k[9..19])),
        Some(4) if k.len() >= 20 => format!("{rd}:[4]:[{}]:[{}]:[{}]", octets(&k[9..19]), k[19], ip(&k[20..])),
        Some(t) => format!("{rd}:[{t}]:{:02x?}", k.get(9..).unwrap_or(&[])),
        None => String::new(),
    }
}

/// Append one NLRI. `raw` overrides the key bytes for families whose key is
/// not the full NLRI (EVPN).
#[inline]
pub fn encode(fam: Family, key: KeyRef<'_>, path_id: Option<u32>, label: u32, raw: Option<&[u8]>, out: &mut Vec<u8>) {
    if let Some(id) = path_id {
        out.extend_from_slice(&id.to_be_bytes());
    }
    let (len, bytes): (u8, &[u8]) = match &key {
        KeyRef::V4(a, l) => (*l, &a[..]),
        KeyRef::V6(a, l) => (*l, &a[..]),
        KeyRef::Raw(b) if fam.vpn() => {
            out.push(b[8] + 24 + 64);
            out.extend_from_slice(&label.to_be_bytes()[1..]);
            out.extend_from_slice(&b[..8]);
            out.extend_from_slice(&b[9..]);
            return;
        }
        KeyRef::Raw(b) if fam.flowspec() => {
            if b.len() < 240 {
                out.push(b.len() as u8);
            } else {
                out.extend_from_slice(&(0xf000 | b.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(b);
            return;
        }
        KeyRef::Raw(b) => {
            match raw {
                Some(r) => out.extend_from_slice(r),
                None if fam == Evpn => encode_evpn_withdraw(b, out),
                None => out.extend_from_slice(b),
            }
            return;
        }
    };
    let n = (len as usize).div_ceil(8);
    if fam.labeled() {
        out.push(len + 24);
        out.extend_from_slice(&label.to_be_bytes()[1..]);
    } else {
        out.push(len);
    }
    out.extend_from_slice(&bytes[..n]);
}

/// Rebuild a withdrawable EVPN NLRI from its key: non-key fields are zero.
fn encode_evpn_withdraw(k: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.push(k[0]);
    out.push(0);
    match k[0] {
        1 => {
            out.extend_from_slice(&k[1..]);
            out.extend_from_slice(&[0; 3]);
        }
        2 => {
            out.extend_from_slice(&k[1..9]);
            out.extend_from_slice(&[0; 10]);
            out.extend_from_slice(&k[9..]);
            out.extend_from_slice(&[0; 3]);
        }
        5 => {
            out.extend_from_slice(&k[1..9]);
            out.extend_from_slice(&[0; 10]);
            out.extend_from_slice(&k[9..]);
            out.extend(std::iter::repeat(0).take(k.len() - 14 + 3));
        }
        _ => out.extend_from_slice(&k[1..]),
    }
    out[start + 1] = (out.len() - start - 2) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(fam: Family, addpath: bool, n: Nlri) {
        let mut b = Vec::new();
        encode(fam, n.key.as_ref(), addpath.then_some(n.path_id), n.label, None, &mut b);
        let mut got = vec![];
        parse(fam, addpath, false, &b, |x| got.push(x)).unwrap();
        assert_eq!(got, vec![n]);
    }

    #[test]
    fn roundtrip() {
        let p: Prefix = "10.1.128.0/17".parse().unwrap();
        let p6: Prefix = "2001:db8::/33".parse().unwrap();
        rt(V4Unicast, false, Nlri { key: p.key(), path_id: 0, label: 0 });
        rt(V6Unicast, true, Nlri { key: p6.key(), path_id: 77, label: 0 });
        rt(V4Labeled, true, Nlri { key: p.key(), path_id: 1, label: 100 << 4 | 1 });
        let rd: RouteDist = "65000:10".parse().unwrap();
        rt(V4Vpn, false, Nlri { key: vpn_key(rd, &p), path_id: 0, label: 100 << 4 | 1 });
        rt(V6Vpn, false, Nlri { key: vpn_key(rd, &p6), path_id: 0, label: 100 << 4 | 1 });
        // Many port numbers, so that the length takes two octets.
        let long = [&[4][..], &[1, 6].repeat(149), &[0x81, 6]].concat();
        rt(V4Flowspec, false, Nlri { key: Key::Raw(long.into()), path_id: 0, label: 0 });
        assert_eq!(vpn_key(rd, &p).as_ref().display(V4Vpn), "65000:10:10.1.128.0/17");
    }

    #[test]
    fn evpn_type2_withdraw_matches_key() {
        let mut raw = vec![2u8, 0];
        raw.extend_from_slice(&[0, 1, 10, 0, 0, 1, 0, 5]); // RD
        raw.extend_from_slice(&[9; 10]); // ESI
        raw.extend_from_slice(&[0, 0, 0, 0, 48, 1, 2, 3, 4, 5, 6, 32, 192, 0, 2, 1]);
        raw.extend_from_slice(&[0, 0, 100]);
        raw[1] = (raw.len() - 2) as u8;
        let k = evpn_key(&raw);
        let mut w = Vec::new();
        encode(Evpn, KeyRef::Raw(&k), None, 0, None, &mut w);
        assert_eq!(w.len(), raw.len());
        assert_eq!(evpn_key(&w), k);
        assert_eq!(KeyRef::Raw(&k).display(Evpn), "10.0.0.1:5:[2]:[0]:[48]:[01:02:03:04:05:06]:[32]:[192.0.2.1]");
    }

    #[test]
    fn malformed_is_rejected() {
        assert!(parse(V4Unicast, false, false, &[33, 1, 2, 3, 4, 5], |_| ()).is_none());
        assert!(parse(V4Unicast, false, false, &[24, 1, 2], |_| ()).is_none());
        assert!(parse(V4Vpn, false, false, &[24, 0, 0, 1], |_| ()).is_none());
    }
}
