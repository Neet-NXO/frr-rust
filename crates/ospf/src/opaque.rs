//! Opaque LSAs with TLVs (RFC 3630, 5392, 7684, 7770): how to put them
//! together, how to take them apart, and how to print them.

use crate::lsa::*;
use igp::te::g;
use igp::wire::{be16, be32, ip4, Wr};
use serde_json::{json, Map, Value};
use std::fmt::Write;

/// Kinds of opaque LSAs, the first byte of their id.
pub const TE: u32 = 1;
pub const GRACE: u32 = 3;
pub const ROUTER_INFO: u32 = 4;
pub const INTER_AS: u32 = 6;
pub const EXT_PREFIX: u32 = 7;
pub const EXT_LINK: u32 = 8;

pub fn put_tlv(b: &mut Vec<u8>, t: u16, v: &[u8]) {
    b.p16(t);
    b.p16(v.len() as u16);
    b.put(v);
    b.resize(b.len().next_multiple_of(4), 0);
}

/// The TLVs in `b`, up to one that is not whole.
#[derive(Clone, Copy)]
pub struct Tlvs<'a>(pub &'a [u8]);

impl<'a> Iterator for Tlvs<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let b = self.0;
        if b.len() < 4 {
            return None;
        }
        let n = be16(b, 2) as usize;
        let v = b.get(4..4 + n)?;
        self.0 = b.get(4 + n.next_multiple_of(4)..).unwrap_or(&[]);
        Some((be16(b, 0), v))
    }
}

/// Text and JSON at the same time.
#[derive(Default)]
struct Out {
    o: String,
    j: Map<String, Value>,
}

impl Out {
    fn set(&mut self, k: &str, v: impl Into<Value>) {
        self.j.insert(k.into(), v.into());
    }
    fn unknown(&mut self, indent: &str, t: u16, v: &[u8]) {
        let _ = writeln!(self.o, "{indent}Unknown TLV: [type(0x{t:x}), length(0x{:x})]", v.len());
        self.set("unknownTLV", json!({"type": format!("0x{t:x}"), "length": format!("0x{:x}", v.len())}));
    }
    fn u32(&mut self, text: &str, k: &str, v: u32) {
        let _ = writeln!(self.o, "  {text}{v}");
        self.set(k, v);
    }
    fn hex(&mut self, text: &str, k: &str, v: u32) {
        let _ = writeln!(self.o, "  {text}0x{v:x}");
        self.set(k, format!("0x{v:x}"));
    }
    fn addr(&mut self, text: &str, k: &str, v: u32) {
        let _ = writeln!(self.o, "  {text}{}", ip4(v));
        self.set(k, ip4(v).to_string());
    }
    fn bandwidth(&mut self, text: &str, k: &str, v: u32) {
        let v = f32::from_bits(v);
        let _ = writeln!(self.o, "  {text}: {} (Bytes/sec)", g(v));
        self.set(k, v as f64);
    }
    fn within(&mut self, k: &str, f: impl FnOnce(&mut Out)) {
        let mut x = Out { o: std::mem::take(&mut self.o), j: Map::new() };
        f(&mut x);
        self.o = x.o;
        self.set(k, x.j);
    }
}

/// The value of an opaque LSA.
pub fn describe(k: &LsaKey, b: &[u8]) -> (String, Value) {
    let mut o = Out::default();
    match k.id >> 24 {
        TE | INTER_AS => {
            for (t, v) in Tlvs(b) {
                match t {
                    1 if v.len() == 4 => o.within("teRouterAddress", |o| o.addr("Router-Address: ", "routerAddress", be32(v, 0))),
                    2 => o.within("teLink", |o| {
                        let _ = writeln!(o.o, "  Link: {} octets of data", v.len());
                        o.set("teLinkDataLength", v.len());
                        Tlvs(v).for_each(|(t, v)| link_attr(o, t, v));
                    }),
                    _ => o.unknown("  ", t, v),
                }
            }
        }
        GRACE => grace(&mut o, b),
        ROUTER_INFO => o.within("routerInformation", |o| router_info(o, b)),
        EXT_PREFIX => o.within("extendedPrefix", |o| {
            Tlvs(b).for_each(|(t, v)| if t == 1 && v.len() >= 8 { ext_prefix(o, v) } else { o.unknown("    ", t, v) });
        }),
        EXT_LINK => o.within("extendedLink", |o| {
            Tlvs(b).for_each(|(t, v)| if t == 1 && v.len() >= 12 { ext_link(o, v) } else { o.unknown("    ", t, v) });
        }),
        _ => {}
    }
    (o.o, Value::Object(o.j))
}

/// Prints a link's attributes alone.
pub fn link_text(tlvs: &[u8]) -> String {
    let mut o = Out::default();
    Tlvs(tlvs).for_each(|(t, v)| link_attr(&mut o, t, v));
    o.o
}

/// The same for router information.
pub fn router_info_text(tlvs: &[u8]) -> String {
    let mut o = Out::default();
    router_info(&mut o, tlvs);
    o.o
}

fn grace(o: &mut Out, b: &[u8]) {
    o.o.push_str("  TLV info:\n");
    for (t, v) in Tlvs(b) {
        let _ = match (t, v.len()) {
            (1, 4) => {
                o.set("gracePeriod", be32(v, 0));
                writeln!(o.o, "   Grace period:{}", be32(v, 0))
            }
            (2, 1) => {
                let r = crate::show::reason(v[0]);
                o.set("restartReason", r);
                writeln!(o.o, "   Restart reason:{r}")
            }
            (3, 4) => {
                o.set("restarterAddress", ip4(be32(v, 0)).to_string());
                writeln!(o.o, "   Restarter address:{}", ip4(be32(v, 0)))
            }
            _ => writeln!(o.o, "   Unknown TLV type {t}"),
        };
    }
}

fn link_attr(o: &mut Out, t: u16, v: &[u8]) {
    let normal = |x: u32| if x >> 31 != 0 { ("Anomalous", "abnormal") } else { ("Normal", "normal") };
    let low = |x: u32| x & 0xff_ffff;
    let w = |i: usize| be32(v, 4 * i);
    let size = match t {
        1 => 1,
        3 | 4 => v.len() & !3,
        8 => 32,
        10 | 11 | 28 => 8,
        _ => 4,
    };
    if v.len() != size {
        return o.unknown("  ", t, v);
    }
    match t {
        1 => {
            let n = match v[0] {
                1 => "Point-to-point",
                2 => "Multiaccess",
                _ => "Unknown",
            };
            let _ = writeln!(o.o, "  Link-Type: {n} ({})", v[0]);
            o.set("accessType", n);
        }
        2 => o.addr("Link-ID: ", "linkID", w(0)),
        3 | 4 => {
            let (n, k) = if t == 3 { ("Local", "localIPAddresses") } else { ("Remote", "remoteIPAddresses") };
            let all: Vec<String> = (0..v.len() / 4).map(|i| ip4(w(i)).to_string()).collect();
            let _ = writeln!(o.o, "  {n} Interface IP Address(es): {}", all.len());
            for (i, a) in all.iter().enumerate() {
                let _ = writeln!(o.o, "    #{i}: {a}");
            }
            o.set(k, all.iter().enumerate().map(|(i, a)| json!({(i.to_string()): a})).collect::<Vec<_>>());
        }
        5 => o.u32("Traffic Engineering Metric: ", "teDefaultMetric", w(0)),
        6 => o.bandwidth("Maximum Bandwidth", "maxLinkBandwidth", w(0)),
        7 => o.bandwidth("Maximum Reservable Bandwidth", "maxResvLinkBandwidth", w(0)),
        8 => {
            o.o.push_str("  Unreserved Bandwidth per Class Type in Byte/s:\n");
            let bw = |i| f32::from_bits(w(i));
            for i in [0, 2, 4, 6] {
                let _ = writeln!(o.o, "    [{i}]: {} (Bytes/sec),\t[{}]: {} (Bytes/sec)", g(bw(i)), i + 1, g(bw(i + 1)));
            }
            o.set("unreservedBandwidth", (0..8).map(|i| json!({(format!("classType-{i}")): bw(i) as f64})).collect::<Vec<_>>());
        }
        9 => o.hex("Resource class/color: ", "administrativeGroup", w(0)),
        10 => {
            o.addr("Local  TE Router ID: ", "localTeRouterID", w(0));
            o.addr("Remote TE Router ID: ", "remoteTeRouterID", w(1));
        }
        11 => {
            o.u32("Link Local  ID: ", "localLinkID", w(0));
            o.u32("Link Remote ID: ", "remoteLinkID", w(1));
        }
        21 => o.u32("Inter-AS TE Remote AS number: ", "remoteAsbrNumber", w(0)),
        22 => o.addr("Inter-AS TE Remote ASBR IP address: ", "remoteAsbrAddress", w(0)),
        27 => {
            let _ = writeln!(o.o, "  {} Average Link Delay: {} (micro-sec)", normal(w(0)).0, low(w(0)));
            o.set("oneWayDelay", low(w(0)));
            o.set("oneWayDelayNormality", normal(w(0)).1);
        }
        28 => {
            let _ = writeln!(o.o, "  {} Min/Max Link Delay: {}/{} (micro-sec)", normal(w(0)).0, low(w(0)), w(1));
            for (k, x) in [("oneWayMinDelay", low(w(0))), ("oneWayMaxDelay", w(1))] {
                o.set(k, x);
                o.set(&format!("{k}Normality"), normal(w(0)).1);
            }
        }
        29 => {
            let _ = writeln!(o.o, "  Delay Variation: {} (micro-sec)", low(w(0)));
            o.set("oneWayDelayVariation", low(w(0)));
        }
        30 => {
            let p = (low(w(0)) as f64 * 0.000003) as f32;
            let _ = writeln!(o.o, "  {} Link Loss: {} (%)", normal(w(0)).0, g(p));
            o.set("oneWayPacketLoss", p as f64);
            o.set("oneWayPacketLossNormality", normal(w(0)).1);
        }
        31 => o.bandwidth("Unidirectional Residual Bandwidth", "oneWayResidualBandwidth", w(0)),
        32 => o.bandwidth("Unidirectional Available Bandwidth", "oneWayAvailableBandwidth", w(0)),
        33 => o.bandwidth("Unidirectional Utilized Bandwidth", "oneWayUtilizedBandwidth", w(0)),
        _ => o.unknown("  ", t, v),
    }
}

/// A label block: size and first label.
pub fn range(v: &[u8]) -> Option<(u32, u32)> {
    if v.len() < 4 {
        return None;
    }
    let base = Tlvs(&v[4..]).find(|(t, _)| *t == 1).and_then(|(_, v)| match v.len() {
        3 => Some(u32::from_be_bytes([0, v[0], v[1], v[2]])),
        4 => Some(be32(v, 0)),
        _ => None,
    })?;
    Some((be32(v, 0) >> 8, base))
}

fn router_info(o: &mut Out, b: &[u8]) {
    let (mut pce, mut sr) = (Map::new(), Map::new());
    for (t, v) in Tlvs(b) {
        match (t, v.len()) {
            (1, 4) => o.hex("Router Capabilities: ", "routerCapabilities", be32(v, 0)),
            (6, _) => {
                std::mem::swap(&mut o.j, &mut pce);
                Tlvs(v).for_each(|(t, v)| pce_attr(o, t, v));
                std::mem::swap(&mut o.j, &mut pce);
            }
            (8, _) => {
                o.o.push_str("  Segment Routing Algorithm TLV:\n");
                let mut l = vec![];
                for (i, a) in v.iter().enumerate() {
                    let (indent, text, js) = match a {
                        0 => ("    ", "SPF".to_string(), "SPF"),
                        1 => ("    ", "Strict SPF".into(), "strictSPF"),
                        _ => ("  ", format!("Unknown value {a}"), "unknown"),
                    };
                    let _ = writeln!(o.o, "{indent}Algorithm {i}: {text}");
                    l.push(json!({(i.to_string()): js}));
                }
                sr.insert("algorithms".into(), json!(l));
            }
            (9 | 14, _) => {
                let Some((size, base)) = range(v) else { continue };
                let (n, k) = if t == 9 { ("Global", "srgb") } else { ("Local", "srlb") };
                let _ = write!(o.o, "  Segment Routing {n} Range TLV:\n    Range Size = {size}\n    SID Label = {base}\n\n");
                sr.insert(k.into(), json!({"upperBound": (base + size).wrapping_sub(1), "lowerBound": base}));
            }
            (12, 2..) => {
                let _ = write!(o.o, "  Segment Routing MSD TLV:\n    Node Maximum Stack Depth = {}\n", v[1]);
                sr.insert("nodeMsd".into(), json!(v[1]));
            }
            _ => o.unknown("  ", t, v),
        }
    }
    for (k, m) in [("pceInformation", pce), ("segmentRouting", sr)] {
        if m.len() > 1 {
            o.set(k, m);
        }
    }
}

fn pce_attr(o: &mut Out, t: u16, v: &[u8]) {
    match (t, v.len()) {
        (1, 8) if be16(v, 0) == 1 => o.addr("PCE Address: ", "pceAddress", be32(v, 4)),
        (1, 20) => {
            let a: [u8; 16] = v[4..].try_into().unwrap_or_default();
            let a = std::net::Ipv6Addr::from(a).to_string();
            let _ = writeln!(o.o, "  PCE Address: {a}");
            o.set("pceAddress", a);
        }
        (2, 4) => o.hex("PCE Path Scope: ", "pcePathScope", be32(v, 0)),
        (3 | 4, 8) => {
            let n = if t == 3 { "Domain" } else { "Neighbor" };
            match be16(v, 0) {
                1 => o.addr(&format!("PCE {n} Area: "), &format!("pce{n}Area"), be32(v, 4)),
                _ => o.u32(&format!("PCE {n} AS: "), &format!("pce{n}AS"), be32(v, 4)),
            }
        }
        (5, 4..) => o.hex("PCE Capabilities Flag: ", "pceCapabilities", be32(v, 0)),
        _ => o.unknown("  ", t, v),
    }
}

/// The label or index at the end of a segment, by the flag that says so.
pub fn sid(v: &[u8], label: bool) -> Option<u32> {
    match (v.len(), label) {
        (3, true) => Some(u32::from_be_bytes([0, v[0], v[1], v[2]]) & 0xf_ffff),
        (4, false) => Some(be32(v, 0)),
        _ => None,
    }
}

fn sid_text(o: &mut Out, v: Option<u32>, label: bool) {
    let Some(v) = v else { return };
    let (n, k) = if label { ("Label", "label") } else { ("Index", "index") };
    let _ = writeln!(o.o, "\t{n}: {v}");
    o.set(k, v);
}

fn ext_prefix(o: &mut Out, v: &[u8]) {
    let a = ip4(be32(v, 4));
    let _ = write!(
        o.o,
        "  Extended Prefix TLV: Length {}\n\tRoute Type: {}\n\tAddress Family: 0x{:x}\n\tFlags: 0x{:x}\n\tAddress: {a}/{}\n",
        v.len(), v[0], v[2], v[3], v[1]
    );
    o.set("routeType", v[0]);
    o.set("addressFamily", format!("0x{:x}", v[2]));
    o.set("flags", format!("0x{:x}", v[3]));
    o.set("address", a.to_string());
    o.set("prefixLength", v[1]);
    o.set("prefixSID", json!({}));
    for (t, v) in Tlvs(&v[8..]) {
        if t != 2 || v.len() < 7 {
            o.unknown("    ", t, v);
            continue;
        }
        o.within("prefixSID", |o| {
            let label = v[0] & 0x08 != 0;
            let _ = write!(o.o, "  Prefix SID Sub-TLV: Length {}\n\tAlgorithm: {}\n\tFlags: 0x{:x}\n\tMT-ID:0x{:x}\n", v.len(), v[3], v[0], v[2]);
            o.set("algorithm", v[3]);
            o.set("flags", format!("0x{:x}", v[0]));
            o.set("mtID", format!("0x{:x}", v[2]));
            sid_text(o, sid(&v[4..], label), label);
        });
    }
}

fn ext_link(o: &mut Out, v: &[u8]) {
    let (id, data) = (ip4(be32(v, 4)), ip4(be32(v, 8)));
    let _ = write!(o.o, "  Extended Link TLV: Length {}\n\tLink Type: 0x{:x}\n\tLink ID: {id}\n\tLink data: {data}\n", v.len(), v[0]);
    o.set("linkType", format!("0x{:x}", v[0]));
    o.set("linkID", id.to_string());
    o.set("linkData", data.to_string());
    let mut sids = vec![];
    for (t, v) in Tlvs(&v[12..]) {
        match (t, v.len()) {
            (2 | 3, _) if v.len() >= if t == 2 { 7 } else { 11 } => {
                let mut x = Out { o: std::mem::take(&mut o.o), j: Map::new() };
                let (label, lan) = (v[0] & 0x40 != 0, t == 3);
                let name = if lan { "LAN-Adj-SID" } else { "Adj-SID" };
                let _ = write!(x.o, "  {name} Sub-TLV: Length {}\n\tFlags: 0x{:x}\n\tMT-ID:0x{:x}\n\tWeight: 0x{:x}\n", v.len(), v[0], v[2], v[3]);
                x.set("flags", format!("0x{:x}", v[0]));
                x.set("mtID", format!("0x{:x}", v[2]));
                x.set("weight", format!("0x{:x}", v[3]));
                if lan {
                    let _ = writeln!(x.o, "\tNeighbor ID: {}", ip4(be32(v, 4)));
                    x.set("neighborID", ip4(be32(v, 4)).to_string());
                }
                sid_text(&mut x, sid(&v[if lan { 8 } else { 4 }..], label), label);
                o.o = x.o;
                sids.push(Value::Object(x.j));
            }
            (0x8000, 4) => {
                let _ = write!(o.o, "  Remote Interface Address Sub-TLV: Length 4\n\tAddress: {}\n", ip4(be32(v, 0)));
                o.set("remoteInterfaceAddress", ip4(be32(v, 0)).to_string());
            }
            _ => o.unknown("    ", t, v),
        }
    }
    o.set("adjacencySID", sids);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_no_danger() {
        let mut r = igp::timer::Rng::new(5);
        for i in 0..100_000 {
            let mut b = vec![];
            for _ in 0..r.u32() % 4 {
                let v: Vec<u8> = (0..r.u32() % 40).map(|_| (r.u32() % 12) as u8).collect();
                put_tlv(&mut b, (r.u32() % 35) as u16, &v);
            }
            let n = b.len();
            if n > 0 && i % 2 == 0 {
                b[r.u32() as usize % n] = r.u32() as u8;
                b.truncate(r.u32() as usize % n);
            }
            describe(&LsaKey { kind: v2::OPAQUE_AREA, id: (r.u32() % 9) << 24, adv: 1 }, &b);
        }
    }

    #[test]
    fn router_information() {
        let mut b = vec![];
        put_tlv(&mut b, 1, &[0x10, 0, 0, 0]);
        put_tlv(&mut b, 8, &[0]);
        let mut v = vec![0, 0x1f, 0x40, 0];
        put_tlv(&mut v, 1, &[0, 0x3e, 0x80]);
        put_tlv(&mut b, 9, &v);
        let (o, j) = describe(&LsaKey { kind: v2::OPAQUE_AREA, id: ROUTER_INFO << 24, adv: 1 }, &b);
        assert_eq!(
            o,
            "  Router Capabilities: 0x10000000\n  Segment Routing Algorithm TLV:\n    Algorithm 0: SPF\n  \
             Segment Routing Global Range TLV:\n    Range Size = 8000\n    SID Label = 16000\n\n"
        );
        assert_eq!(j["routerInformation"]["segmentRouting"], json!({"algorithms": [{"0": "SPF"}], "srgb": {"upperBound": 23999, "lowerBound": 16000}}));
    }
}
