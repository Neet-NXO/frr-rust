//! Text notation for routes, shared by the unit tests and `bgp-diff`.

use crate::blob::Blob;
use crate::wire::{
    aspath,
    attr::{self, Attrs},
    nlri::{vpn_key, Family, Key, Nlri, Prefix},
};
use std::net::Ipv4Addr;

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
            "rt" => a.ecomm = attr::canon_list(&v.split(',').flat_map(|x| attr::parse_ecomm(2, x).unwrap()).collect::<Vec<_>>(), 8),
            "ecomm" => a.ecomm = crate::blob::Blob::new(&(0..v.len() / 2).map(|i| u8::from_str_radix(&v[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>()),
            "otc" => a.edit_extra(|x| x.otc = Some(v.parse().unwrap())),
            "aigp" => a.edit_extra(|x| x.aigp = Some(v.parse().unwrap())),
            "orig" => a.edit_extra(|x| x.originator = Some(v.parse::<Ipv4Addr>().unwrap().octets())),
            "cluster" => a.edit_extra(|x| x.cluster = crate::blob::Blob::new(&v.parse::<Ipv4Addr>().unwrap().octets())),
            "other" => a.edit_extra(|x| x.other = vec![(0xc0, v.parse().unwrap(), crate::blob::Blob::new(&[1, 2]))]),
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

/// A route: `[family|]prefix[#path id]`. Families: `v4m`, `lab4` (`prefix,label`),
/// `vpn4` (`rd,prefix,label`), and `evpn` or `flow4` with the NLRI in hex.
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
        Some((f @ ("evpn" | "flow4"), h)) => {
            let raw: Option<Vec<u8>> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
            mk(if f == "evpn" { Family::Evpn } else { Family::V4Flowspec }, Key::Raw(raw?.into()), 0)
        }
        _ => None,
    }
}
