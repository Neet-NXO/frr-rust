//! Text notation for routes, shared by the unit tests and `bgp-diff`.

use crate::blob::Blob;
use crate::engine::evpn;
use crate::wire::{
    aspath,
    attr::{self, Attrs},
    nlri::{vpn_key, Family, Key, Nlri, Prefix},
};
use std::net::Ipv4Addr;

fn add_ecomm(a: &mut Attrs, v: Vec<u8>) {
    a.ecomm = if a.ecomm.is_empty() { crate::blob::Blob::new(&v) } else { attr::canon_list(&[&a.ecomm[..], &v].concat(), 8) };
}

/// Attributes from "key=value" words. Default: a route of neighbour `n`.
pub fn attrs(n: u8, ebgp: bool, s: &str) -> Attrs {
    let mut a = Attrs { origin: 0, nexthop: Ipv4Addr::new(10, 0, 0, n).into(), flags: attr::F_NEXTHOP, ..Default::default() };
    if ebgp {
        a.as_path = aspath::from_seq(&[65000 + n as u32]);
    }
    for w in s.split_whitespace() {
        let (k, v) = w.split_once('=').unwrap();
        match k {
            "nh" => a.nexthop = v.parse().unwrap(),
            "path" => a.as_path = path(v),
            "med" => {
                a.med = v.parse().unwrap();
                a.flags |= attr::F_MED;
            }
            "lp" => {
                a.local_pref = v.parse().unwrap();
                a.flags |= attr::F_LOCAL_PREF;
            }
            "origin" => a.origin = v.parse().unwrap(),
            "comm" => a.set_communities(v.split(',').map(|c| attr::parse_community(c).unwrap()).collect()),
            "lcomm" => a.lcomm = attr::canon_list(&attr::parse_lcomm(v).unwrap(), 12),
            "rt" => add_ecomm(&mut a, v.split(',').flat_map(|x| attr::parse_ecomm(2, x).unwrap()).collect()),
            "ecomm" => add_ecomm(&mut a, (0..v.len() / 2).map(|i| u8::from_str_radix(&v[2 * i..2 * i + 2], 16).unwrap()).collect()),
            "otc" => a.edit_extra(|x| x.otc = Some(v.parse().unwrap())),
            "aigp" => a.edit_extra(|x| x.aigp = Some(v.parse().unwrap())),
            "orig" => a.edit_extra(|x| x.originator = Some(v.parse::<Ipv4Addr>().unwrap().octets())),
            "cluster" => a.edit_extra(|x| x.cluster = crate::blob::Blob::new(&v.parse::<Ipv4Addr>().unwrap().octets())),
            "other" => a.edit_extra(|x| x.other = vec![(0xc0, v.parse().unwrap(), crate::blob::Blob::new(&[1, 2]))]),
            "psid" => a.set_other(0xc0, attr::PREFIX_SID, Some(&(0..v.len() / 2).map(|i| u8::from_str_radix(&v[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>())),
            "label" => a.label = v.parse::<u32>().unwrap() << 4 | 1,
            _ => panic!("{k}"),
        }
    }
    a
}

/// Compact text form of received attributes; absent ones are left out.
pub fn text(a: &Attrs) -> String {
    let mut o = format!("nh={} path={}", a.nexthop, aspath::to_string(&a.as_path).replace(' ', ","));
    let mut add = |k: &str, v: String| {
        if !v.is_empty() {
            o += &format!(" {k}={}", v.replace(' ', ","));
        }
    };
    add("origin", if a.origin == 0 { String::new() } else { a.origin.to_string() });
    add("med", if a.has(attr::F_MED) { a.med.to_string() } else { String::new() });
    add("lp", if a.has(attr::F_LOCAL_PREF) { a.local_pref.to_string() } else { String::new() });
    add("comm", attr::comm_string(a));
    add("lcomm", attr::lcomm_string(a));
    add("ecomm", attr::ecomm_string(a));
    let x = a.x();
    add("agg", x.aggregator.map_or(String::new(), |(n, r)| format!("{n}/{}", Ipv4Addr::from(r))));
    add("atomic", if a.has(attr::F_ATOMIC) { "1".into() } else { String::new() });
    add("orig", x.originator.map_or(String::new(), |r| Ipv4Addr::from(r).to_string()));
    add("cluster", x.cluster.chunks(4).map(|c| Ipv4Addr::from(<[u8; 4]>::try_from(c).unwrap()).to_string()).collect::<Vec<_>>().join(","));
    add("otc", x.otc.map_or(String::new(), |x| x.to_string()));
    add("aigp", x.aigp.map_or(String::new(), |x| x.to_string()));
    add("other", x.other.iter().map(|o| format!("{}:{}", o.1, o.2.iter().map(|b| format!("{b:02x}")).collect::<String>())).collect::<Vec<_>>().join(","));
    add("label", if a.label != 0 { (a.label >> 4).to_string() } else { String::new() });
    o
}

/// `1,2,{3,4}`; braces enclose a set at the end.
fn path(s: &str) -> Blob {
    let nums = |s: &str| s.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect::<Vec<u32>>();
    let (seq, set) = s.split_once('{').unwrap_or((s, ""));
    let mut p = aspath::from_seq(&nums(seq)).to_vec();
    let set = nums(set.trim_end_matches('}'));
    if !set.is_empty() {
        p.extend([aspath::SET, set.len() as u8]);
        p.extend(set.iter().flat_map(|x| x.to_be_bytes()));
    }
    Blob::new(&p)
}

fn evpn(s: &str) -> Option<evpn::Nlri> {
    use crate::config::parse_octets;
    use evpn::Kind::*;
    let f: Vec<&str> = s.split(',').collect();
    let at = |i: usize| f.get(i).copied().filter(|x| *x != "-");
    let num = |i: usize| at(i).map_or(Some(0), |x| x.parse().ok());
    let esi = |i: usize| at(i).map_or(Some([0; 10]), parse_octets);
    let (esi, tag, kind) = match f[0] {
        "mac" => (esi(6)?, 0, Host { mac: parse_octets(at(2)?)?, ip: at(3).map(|a| a.parse()).transpose().ok()?, vni: num(4)?, l3: num(5)? }),
        "flood" => ([0; 10], 0, Flood { ip: at(2)?.parse().ok()? }),
        "ead" => (esi(2)?, num(3)?, Ead { label: num(4)? }),
        "es" => (esi(2)?, 0, Es { ip: at(3)?.parse().ok()? }),
        "prefix" => (esi(5)?, 0, Prefix { prefix: at(2)?.parse().ok()?, gateway: at(3).map(|a| a.parse()).transpose().ok()?, vni: num(4)? }),
        _ => return None,
    };
    Some(evpn::Nlri { rd: at(1)?.parse().ok()?, esi, tag, kind })
}

/// What is not part of the name of an EVPN route.
pub fn evpn_text(raw: &[u8]) -> String {
    let Some(n) = evpn::Nlri::parse(raw) else { return String::new() };
    let mut o = match n.kind {
        evpn::Kind::Ead { label } => format!(" vni={label}"),
        evpn::Kind::Host { vni, l3, .. } => format!(" vni={vni},{l3}"),
        evpn::Kind::Prefix { gateway, vni, .. } => format!(" vni={vni}{}", gateway.map_or(String::new(), |g| format!(" gateway={g}"))),
        _ => String::new(),
    };
    if n.esi != [0; 10] {
        o += &format!(" esi={}", crate::wire::nlri::octets(&n.esi));
    }
    o
}

/// A route: `[family|]prefix[#path id]`. Families: `v4m`, `lab4` (`prefix,label`),
/// `vpn4` (`rd,prefix,label`), and `evpn` or `flow4` with the NLRI in hex.
/// EVPN routes can also be `mac,RD,MAC,IP,VNI,VNI of the VRF,ESI`,
/// `flood,RD,IP`, `ead,RD,ESI,TAG,LABEL`, `es,RD,ESI,IP`, and
/// `prefix,RD,PREFIX,GATEWAY,VNI,ESI`, with `-` for what is not there.
pub fn item(s: &str) -> Option<(Family, Nlri)> {
    let (s, id) = s.split_once('#').unwrap_or((s, "0"));
    let path_id = id.parse().ok()?;
    let mk = |f, key, label: u32| Some((f, Nlri { key, path_id, label: if label > 0 { label << 4 | 1 } else { 0 } }));
    let plain = |p: &str| p.parse::<Prefix>().ok();
    match s.split_once('|') {
        None => {
            let p = plain(s)?;
            mk(if p.addr.is_ipv6() { Family::V6Unicast } else { Family::V4Unicast }, p.key(), 0)
        }
        Some(("v4m", p)) => mk(Family::V4Multicast, plain(p)?.key(), 0),
        Some(("lab4", x)) => {
            let (p, l) = x.split_once(',')?;
            mk(Family::V4Labeled, plain(p)?.key(), l.parse().ok()?)
        }
        Some(("vpn4", x)) => {
            let v: Vec<&str> = x.split(',').collect();
            mk(Family::V4Vpn, vpn_key(v.first()?.parse().ok()?, &plain(v.get(1)?)?), v.get(2)?.parse().ok()?)
        }
        Some(("evpn", h)) if h.contains(',') => mk(Family::Evpn, Key::Raw(evpn(h)?.encode().into()), 0),
        Some((f @ ("evpn" | "flow4"), h)) => {
            let raw: Option<Vec<u8>> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
            mk(if f == "evpn" { Family::Evpn } else { Family::V4Flowspec }, Key::Raw(raw?.into()), 0)
        }
        _ => None,
    }
}

/// A BMP collector: what the messages of one connection say.
#[derive(Default)]
pub struct Collector {
    data: Vec<u8>,
    /// "NEIGHBOUR POLICY FAMILY PREFIX" -> attributes
    pub routes: std::collections::BTreeMap<String, String>,
    pub events: Vec<String>,
    /// Families received with path ids, by neighbour.
    addpath: std::collections::HashMap<String, Vec<Family>>,
}

impl Collector {
    pub fn feed(&mut self, d: &[u8]) {
        self.data.extend_from_slice(d);
        loop {
            let Some(l) = self.data.get(1..5).map(|l| u32::from_be_bytes(l.try_into().unwrap()) as usize) else { return };
            if self.data.len() < l {
                return;
            }
            let rest = self.data.split_off(l);
            let m = std::mem::replace(&mut self.data, rest);
            assert_eq!(m[0], 3, "version");
            self.message(m[5], &m[6..]);
        }
    }

    fn message(&mut self, typ: u8, m: &[u8]) {
        use crate::wire::open::{negotiate, Open};
        use crate::wire::update::{parse, Batch, Run};
        let tlvs = |mut t: &[u8]| {
            let mut o = vec![];
            while t.len() >= 4 {
                let l = u16::from_be_bytes([t[2], t[3]]) as usize;
                o.push((u16::from_be_bytes([t[0], t[1]]), t[4..4 + l].to_vec()));
                t = &t[4 + l..];
            }
            o
        };
        if typ == 4 {
            let l = tlvs(m);
            assert!(l.iter().any(|t| t.0 == 1) && l.iter().any(|t| t.0 == 2));
            return self.events.push("initiation".into());
        }
        let (h, m) = m.split_at(42);
        let a: [u8; 16] = h[10..26].try_into().unwrap();
        let addr: std::net::IpAddr = if h[1] & 0x80 != 0 { a.into() } else { <[u8; 4]>::try_from(&a[12..]).unwrap().into() };
        let peer = match (h[0], u64::from_be_bytes(h[2..10].try_into().unwrap())) {
            (3, 0) => "loc-rib".to_string(),
            (3, _) => "vrf loc-rib".into(),
            (1, _) => format!("vrf {addr}"),
            _ => addr.to_string(),
        };
        let asn = u32::from_be_bytes(h[26..30].try_into().unwrap());
        let id = Ipv4Addr::from(<[u8; 4]>::try_from(&h[30..34]).unwrap());
        match typ {
            0 => {
                let policy = if h[1] & 0x40 != 0 { "post" } else if h[0] == 3 { "rib" } else { "pre" };
                let ctx = attr::ParseCtx { as4: true, confed: true, aigp: true, martian: true, ..Default::default() };
                let mut b = Batch::default();
                let ap = self.addpath.get(&peer).cloned().unwrap_or_default();
                // Local routes have next hop 0.0.0.0, which `parse` refuses.
                let mut m = m.to_vec();
                if let Some(i) = m.windows(7).position(|w| w == [0x40, attr::NEXT_HOP, 4, 0, 0, 0, 0]) {
                    m[i + 6] = 1;
                }
                parse(&m, &ctx, &crate::wire::nlri::FAMILIES, &ap, |_| 0, &mut b).expect("good UPDATE");
                assert_eq!(b.errors, 0, "{:?}", b.last_error);
                let name = |f: Family, n: &Nlri| format!("{peer} {policy} {} {}#{}", f.name(), n.key.as_ref().display(f), n.path_id);
                for r in &b.runs {
                    match r {
                        Run::Announce(f, a, _, r) => {
                            for n in &b.nlri[r.start as usize..r.end as usize] {
                                let mut a = (**a).clone();
                                a.label = n.label;
                                self.routes.insert(name(*f, n), text(&a));
                            }
                        }
                        Run::Withdraw(f, r) => {
                            for n in &b.nlri[r.start as usize..r.end as usize] {
                                self.routes.remove(&name(*f, n));
                            }
                        }
                        Run::EndOfRib(f) => self.events.push(format!("{peer} {policy} end of rib {}", f.name())),
                        Run::Refresh(..) => {}
                    }
                }
            }
            1 => {
                let n = u32::from_be_bytes(m[..4].try_into().unwrap());
                let l = tlvs(&m[4..]);
                assert_eq!(n as usize, l.len());
                let l: Vec<String> = l.iter().map(|(t, v)| format!("{t}={}", v.iter().fold(0u64, |n, b| n << 8 | *b as u64))).collect();
                self.events.push(format!("{peer} statistics {}", l.join(" ")));
            }
            2 => {
                let start = format!("{peer} ");
                self.routes.retain(|k, _| !k.starts_with(&start));
                self.events.push(match m[0] {
                    1 | 3 => format!("{peer} down {} {}/{}", m[0], m[20], m[21]),
                    r => format!("{peer} down {r}"),
                });
            }
            3 => {
                let len = |m: &[u8]| u16::from_be_bytes([m[16], m[17]]) as usize;
                let (sent, rest) = m[20..].split_at(len(&m[20..]));
                let (received, rest) = rest.split_at(len(rest));
                let (s, r) = (Open::decode(sent).expect("OPEN"), Open::decode(received).expect("OPEN"));
                self.addpath.insert(peer.clone(), negotiate(&s, &r).addpath_rx);
                let info: String = tlvs(rest).iter().map(|(t, v)| format!(" {t}={}", String::from_utf8_lossy(v))).collect();
                self.events.push(format!("{peer} up as={asn} id={id} open={}/{}{info}", s.asn, r.asn));
            }
            6 => {
                for (t, v) in tlvs(m) {
                    self.events.push(if t == 0 { format!("{peer} mirror type={} length={}", v[18], v.len()) } else { format!("{peer} mirror info {v:?}") });
                }
            }
            _ => panic!("message type {typ}"),
        }
    }
}
