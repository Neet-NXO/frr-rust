//! What an LSP says, as FRR prints it in `show isis database detail`.

use crate::conf::mt_name;
use crate::tlv::*;
use igp::te::g;
use igp::wire::{be16, be32, Rd};
use rib_api::Prefix;
use serde_json::{json, Map, Value};
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Text and JSON of the same things.
#[derive(Default)]
struct Out {
    text: String,
    json: Map<String, Value>,
}

macro_rules! line {
    ($o:expr, $ind:expr, $($a:tt)*) => {{
        let _ = write!($o.text, "{:1$}", "", $ind);
        let _ = writeln!($o.text, $($a)*);
    }};
}

impl Out {
    fn set(&mut self, k: &str, v: impl Into<Value>) {
        self.json.insert(k.into(), v.into());
    }
    /// Adds to a list, which starts with its first entry.
    fn push(&mut self, k: &str, v: impl Into<Value>) {
        if let Some(a) = self.json.entry(k).or_insert_with(|| json!([])).as_array_mut() {
            a.push(v.into());
        }
    }
    /// What `f` writes is JSON of its own, but text of the same.
    fn inner(&mut self, f: impl FnOnce(&mut Out)) -> Value {
        let mut o = Out { text: std::mem::take(&mut self.text), json: Map::new() };
        f(&mut o);
        self.text = o.text;
        Value::Object(o.json)
    }
}

/// Names as the TLV text uses them: "standard" for the first topology.
fn mt_text(mt: u16) -> String {
    if mt == MT_STD { "standard".into() } else { mt_name(mt) }
}

pub fn nlpid(p: u8) -> String {
    match p {
        NLPID4 => "IPv4".into(),
        NLPID6 => "IPv6".into(),
        0x80 => "SNAP".into(),
        0x81 => "CLNP".into(),
        0x82 => "ES-IS".into(),
        _ => p.to_string(),
    }
}

fn algorithm(a: u8) -> &'static str {
    match a {
        0 => "SPF",
        1 => "Strict SPF",
        255 => "Unset",
        128.. => "Flex-Algo",
        _ => "Unknown",
    }
}

fn behavior(c: u16) -> &'static str {
    match c {
        0 => "Reserved",
        0x01 => "End",
        0x02 => "End PSP",
        0x05 => "End.X",
        0x06 => "End.X PSP",
        0x0e => "End.B6.Encaps",
        0x12 => "End.DT6",
        0x13 => "End.DT4",
        0x14 => "End.DT46",
        0x1b => "End.B6.Encaps.Red",
        0x1d => "End PSP/USD",
        0x21 => "End.X PSP/USD",
        0x2b => "uN",
        0x2c => "uN PSP",
        0x30 => "uN PSP/USD",
        0x34 => "uA",
        0x35 => "uA PSP",
        0x39 => "uA PSP/USD",
        0x3e => "uDT6",
        0x3f => "uDT4",
        0x40 => "uDT46",
        0x5d => "uB6.Encaps",
        0x5e => "uB6.Encaps.Red",
        0xffff => "Opaque",
        _ => "Unspec",
    }
}

/// The numbers of the bits that are set, broken into lines.
pub fn bits(words: &[u32], indent: usize) -> String {
    let (mut s, mut line) = (String::new(), 0);
    let set = words.iter().enumerate().flat_map(|(i, w)| (0..32).filter(move |b| w >> b & 1 != 0).map(move |b| i * 32 + b));
    for (n, b) in set.enumerate() {
        if n > 0 {
            s.push_str(", ");
            line += 2;
        }
        if line >= 37 {
            let _ = write!(s, "\n{:1$}", "", indent);
            line = 0;
        }
        let t = b.to_string();
        line += t.len();
        s.push_str(&t);
    }
    if s.is_empty() { "not-set".into() } else { s }
}

/// An extended group, most significant word first.
pub fn group(words: &[u32], indent: usize) -> String {
    if words.is_empty() {
        return "not-set".into();
    }
    if words.iter().all(|w| *w == 0) {
        return "0x00000000".into();
    }
    let mut s = String::from("0x");
    for (n, w) in words.iter().rev().skip_while(|w| **w == 0).enumerate() {
        if n > 0 && n % 4 == 0 {
            let _ = write!(s, "\n{:1$}0x", "", indent);
        }
        let _ = write!(s, "{w:08x} ");
    }
    s
}

fn words(v: &[u8]) -> Vec<u32> {
    v.chunks_exact(4).map(|c| be32(c, 0)).collect()
}

fn on(flags: u8, bit: u8) -> char {
    if flags & bit != 0 { '1' } else { '0' }
}

fn state(v: u32) -> &'static str {
    if v & 0x8000_0000 != 0 { "Anomalous" } else { "Normal" }
}
const VALUE: u32 = 0xff_ffff;

/// Attributes of a link that also occur per application.
fn link_attrs(o: &mut Out, i: usize, subs: &[(u8, &[u8])], app: bool) {
    let of = |t: u8, n: usize| subs.iter().filter(move |s| s.0 == t && s.1.len() >= n).map(|s| s.1).next();
    let num = |t: u8| of(t, 4).map(|v| be32(v, 0));
    let bw = |t: u8| num(t).map(f32::from_bits);
    if let Some(v) = num(3) {
        o.set(if app { "adminGroup" } else { "admGroup" }, format!("0x{v:x}"));
        line!(o, i, "Admin Group: 0x{v:08x}");
        line!(o, i + 2, "Bit positions: {}", bits(&[v], i + 13));
    }
    if let Some(v) = of(14, 4).map(words) {
        o.set("extendedAdminGroup", v.iter().enumerate().map(|(i, w)| (i.to_string(), json!(format!("0x{w:x}")))).collect::<Map<_, _>>());
        line!(o, i, "Ext Admin Group: {}", group(&v, i + 17));
        line!(o, i + 2, "Bit positions: {}", bits(&v, i + 17));
    }
    if !app {
        if let Some(v) = of(4, 8) {
            o.set("linkLocalId", be32(v, 0));
            o.set("linkRemoteId", be32(v, 4));
            line!(o, i, "Link Local  ID: {}", be32(v, 0));
            line!(o, i, "Link Remote ID: {}", be32(v, 4));
        }
        for (t, k, what) in [(6, "localIfaceIp", "Local Interface IP"), (8, "remoteIfaceIp", "Remote Interface IP")] {
            if let Some(v) = num(t).map(Ipv4Addr::from) {
                o.set(k, v.to_string());
                line!(o, i, "{what} Address(es): {v}");
            }
        }
        for (t, k, what) in [(12, "localIfaceIpv6", "Local Interface IPv6"), (13, "remoteIfaceIpv6", "Remote Interface IPv6")] {
            if let Some(v) = of(t, 16).and_then(|v| Rd(v).u128()).map(Ipv6Addr::from) {
                o.set(k, v.to_string());
                line!(o, i, "{what} Address(es): {v}");
            }
        }
    }
    if let Some(v) = bw(9) {
        o.set("maxBandwithBytesSec", g(v));
        line!(o, i, "Maximum Bandwidth: {} (Bytes/sec)", g(v));
    }
    if let Some(v) = bw(10) {
        o.set("maxResBandwithBytesSec", g(v));
        line!(o, i, "Maximum Reservable Bandwidth: {} (Bytes/sec)", g(v));
    }
    if let Some(v) = of(11, 32) {
        let b: Vec<String> = words(&v[..32]).into_iter().map(|x| g(f32::from_bits(x))).collect();
        o.set("unrsvBandwithBytesSec", b.iter().enumerate().map(|(i, x)| (i.to_string(), json!(x))).collect::<Map<_, _>>());
        line!(o, i, "Unreserved Bandwidth:");
        for j in (0..8).step_by(2) {
            line!(o, if app { i } else { i + 2 }, "[{j}]: {} (Bytes/sec),\t[{}]: {} (Bytes/sec)", b[j], j + 1, b[j + 1]);
        }
    }
    if let Some(v) = of(18, 3).and_then(|v| Rd(v).u24()) {
        o.set("teMetric", v);
        line!(o, i, "Traffic Engineering Metric: {v}");
    }
    if !app {
        if let Some(v) = num(24) {
            o.set("interAsTeRemoteAs", v);
            line!(o, i, "Inter-AS TE Remote AS number: {v}");
        }
        if let Some(v) = num(25).map(Ipv4Addr::from) {
            o.set("interAsTeRemoteAsbrIp", v.to_string());
            line!(o, i, "Inter-AS TE Remote ASBR IP address: {v}");
        }
    }
    if let Some(v) = num(33) {
        o.set("avgDelay", json!({"delay": state(v), "microSec": v & VALUE}));
        line!(o, i, "{} Average Link Delay: {} (micro-sec)", state(v), v & VALUE);
    }
    if let Some(v) = of(34, 8).map(words) {
        let range = format!("{} / {}", v[0] & VALUE, v[1] & VALUE);
        o.set("maxMinDelay", json!({"delay": state(v[0]), "microSec": range}));
        line!(o, i, "{} Min/Max Link Delay: {range} (micro-sec)", state(v[0]));
    }
    if let Some(v) = num(35) {
        o.set("delayVariationMicroSec", v & VALUE);
        line!(o, i, "Delay Variation: {} (micro-sec)", v & VALUE);
    }
    if let Some(v) = num(36) {
        let loss = g(((v & VALUE) as f64 * 0.000_003) as f32);
        o.set("linkPacketLoss", json!({"loss": state(v), "percentage": loss}));
        line!(o, i, "{} Link Packet Loss: {loss} (%)", state(v));
    }
    for (t, k, what) in [(37, "Residual", "Residual"), (38, "Available", "Available"), (39, "Utilized", "Utilized")] {
        if let Some(v) = bw(t) {
            o.set(&format!("unidir{k}BandBytesSec"), g(v));
            line!(o, i, "Unidir. {what} Bandwidth: {} (Bytes/sec)", g(v));
        }
    }
}

/// The attributes of a link, as `show isis mpls-te interface` has them.
pub fn te_params(subs: &[u8]) -> String {
    let all: Vec<(u8, &[u8])> = Tlvs(subs).collect();
    let mut o = Out::default();
    link_attrs(&mut o, 4, &all, false);
    let mut out = String::new();
    // Bit positions are not shown here, and two names are longer.
    for l in o.text.lines().filter(|l| !l.contains("Bit positions") && !l.contains("Ext Admin Group")) {
        match l.trim().strip_prefix("Admin Group: ").and_then(|n| u32::from_str_radix(n.trim_start_matches("0x"), 16).ok()) {
            Some(n) => out.push_str(&format!("    Administrative Group: 0x{n:x}\n")),
            None => out.push_str(&(l.replace("Unidir. ", "Unidirectional ") + "\n")),
        }
    }
    out
}

const ADJ_FLAGS: [(char, u8); 6] = [('F', 0x80), ('B', 0x40), ('V', 0x20), ('L', 0x10), ('S', 0x08), ('P', 0x04)];

/// Label (3 bytes) or index (4 bytes).
fn label_or_index(v: &[u8]) -> Option<u32> {
    match v.len() {
        3 => Rd(v).u24().map(|l| l & 0xf_ffff),
        4.. => Some(be32(v, 0)),
        _ => None,
    }
}

fn sid_structure(o: &mut Out, i: usize, subs: &[u8]) {
    for v in Tlvs(subs).of(1).filter(|v| v.len() == 4) {
        o.set("srv6SidStructure", json!({"locBlockLen": v[0], "locNodeLen": v[1], "funcLen": v[2], "argLen": v[3]}));
        line!(o, i, "SRv6 SID Structure Locator Block length: {}, Locator Node length: {}, Function length: {}, Argument length: {}, ", v[0], v[1], v[2], v[3]);
    }
}

fn link_subs(o: &mut Out, i: usize, subs: &[u8], mt: u16) {
    let all: Vec<(u8, &[u8])> = Tlvs(subs).collect();
    link_attrs(o, i, &all, false);
    for (t, v) in all.iter().filter(|s| s.0 == 31 || s.0 == 32) {
        let lan = *t == 32;
        let head = if lan { 8 } else { 2 };
        let Some(sid) = v.get(head..).and_then(label_or_index) else { continue };
        // The other family's are in the same TLV if there is but one topology.
        if lan && matches!((mt, v[0] & 0x80 != 0), (MT_STD, true) | (MT_V6, false)) {
            continue;
        }
        let mut j = json!({"sid": sid, "weight": v[1]});
        ADJ_FLAGS.iter().for_each(|(c, b)| j[format!("flag{c}")] = json!(v[0] & b != 0));
        o.push(if lan { "lanAdjSid" } else { "adjSid" }, j);
        let f = |b| on(v[0], b);
        line!(
            o, i, "{}Adjacency-SID: {sid}, Weight: {}, Flags: F:{} B:{}, V:{}, L:{}, S:{}, P:{}",
            if lan { "Lan-" } else { "" }, v[1], f(0x80), f(0x40), f(0x20), f(0x10), f(0x08), f(0x04)
        );
        if lan {
            line!(o, 0, "  Neighbor-ID: {}", Id(&v[2..8]));
        }
    }
    for (t, v) in all.iter().filter(|s| s.0 == 43 || s.0 == 44) {
        let lan = *t == 44;
        let mut r = Rd(v);
        let nb: Option<SysId> = if lan { r.arr() } else { None };
        let (Some(flags), Some(algo), Some(weight), Some(code), Some(sid), Some(n)) = (r.u8(), r.u8(), r.u8(), r.u16(), r.u128(), r.u8()) else { continue };
        let sid = Ipv6Addr::from(sid);
        let more = r.take(n as usize).unwrap_or_default();
        let f = |b| on(flags, b);
        let _ = write!(
            o.text, "{:i$}SRv6 {}End.X SID: {sid}, Algorithm: {}, Weight: {weight}, Endpoint Behavior: {}, Flags: B:{}, S:{}, P:{}",
            "", if lan { "Lan " } else { "" }, algorithm(algo), behavior(code), f(0x80), f(0x40), f(0x20)
        );
        o.text.push_str(&nb.map_or("\n".into(), |s| format!(" Neighbor-ID: {}\n", Id(&s))));
        let mut j = json!({"sid": sid.to_string(), "algorithm": algorithm(algo), "weight": weight, "behavior": behavior(code),
            "flagB": flags & 0x80 != 0, "flagS": flags & 0x40 != 0, "flagP": flags & 0x20 != 0});
        if let Some(s) = nb {
            j["neighborID"] = json!(Id(&s).to_string());
        }
        if let (Value::Object(x), Some(j)) = (o.inner(|o| sid_structure(o, i + 4, more)), j.as_object_mut()) {
            j.extend(x);
        }
        o.push(if lan { "srv6LanEndxSID" } else { "srv6EndXSID" }, j);
    }
    for (_, v) in all.iter().filter(|s| s.0 == 16 && s.1.len() >= 2) {
        app_attrs(o, i, v);
    }
}

fn app_attrs(o: &mut Out, i: usize, v: &[u8]) {
    let (legacy, std_len, own_len) = (v[0] >> 7, (v[0] & 0x7f) as usize, (v[1] & 0x7f) as usize);
    let mut r = Rd(&v[2..]);
    let (Some(s), Some(u)) = (r.take(std_len), r.take(own_len)) else { return };
    let (s, u) = (s.first().copied().unwrap_or(0), u.first().copied().unwrap_or(0));
    let names = [(0x80, " RSVP-TE"), (0x40, " SR-Policy"), (0x20, " Loop-Free-Alternate"), (0x10, " Flex-Algo")];
    let names: String = names.iter().filter(|n| s & n.0 != 0).map(|n| n.1).collect();
    line!(o, i, "Application Specific Link Attributes:");
    line!(o, i + 2, "L flag: {legacy}, SA-Length: {std_len}, UDA-Length: {own_len}");
    line!(o, i + 2, "Standard Applications: 0x{s:02x}{names}");
    line!(o, i + 2, "User Defined Applications: 0x{u:02x}");
    let all: Vec<(u8, &[u8])> = Tlvs(r.0).collect();
    let j = o.inner(|o| {
        o.set("legacyFlag", legacy != 0);
        o.set("standardApp", format!("0x{s:02x}"));
        link_attrs(o, i + 2, &all, true);
    });
    o.set("asla", j);
}

fn prefix_subs(o: &mut Out, i: usize, subs: &[u8], locator: bool) {
    for v in Tlvs(subs).of(3).filter(|v| v.len() >= 5 && !locator) {
        let Some(sid) = label_or_index(&v[2..]) else { continue };
        let value = v[0] & 0x08 != 0;
        let has = |b: u8| v[0] & b != 0;
        o.push("sr", json!({(if value { "label" } else { "index" }): sid, "alg": v[1], "flags": {
            "readvertised": has(0x80), "node": has(0x40), "noPHP": has(0x20), "explicitNull": has(0x10), "value": value, "local": has(0x04)}}));
        let mut f = String::new();
        for (b, yes, no) in [(0x80, " READVERTISED", ""), (0x40, " NODE", ""), (0x20, " NO-PHP", " PHP"), (0x10, " EXPLICIT-NULL", ""), (0x08, " VALUE", ""), (0x04, " LOCAL", "")] {
            f.push_str(if has(b) { yes } else { no });
        }
        line!(o, i, "SR Prefix-SID {}: {sid}, Algorithm: {}, Flags:{f}", if value { "Label" } else { "Index" }, v[1]);
    }
    for v in Tlvs(subs).of(22).filter(|v| !v.is_empty() && !locator) {
        let mut a = [0; 16];
        let n = (v[0] as usize).div_ceil(8);
        if v[0] > 128 || v.len() <= n {
            continue;
        }
        a[..n].copy_from_slice(&v[1..=n]);
        let p = Prefix::v6(u128::from_be_bytes(a), v[0]);
        o.set("ipv6SrcPrefix", p.to_string());
        line!(o, i, "IPv6 Source Prefix: {p}");
    }
    for v in Tlvs(subs).of(5).filter(|_| locator) {
        let mut r = Rd(v);
        let (Some(_), Some(code), Some(sid), Some(n)) = (r.u8(), r.u16(), r.u128(), r.u8()) else { continue };
        let sid = Ipv6Addr::from(sid);
        line!(o, i, "SRv6 End SID Endpoint Behavior: {}, SID value: {sid}", behavior(code));
        let more = r.take(n as usize).unwrap_or_default();
        let j = o.inner(|o| {
            o.set("endpointBehavior", behavior(code));
            o.set("sidValue", sid.to_string());
            if !more.is_empty() {
                line!(o, i, "  Sub-Sub-TLVs:");
                let x = o.inner(|o| sid_structure(o, i + 4, more));
                o.set("subsubtlvs", x);
            }
        });
        o.set("srv6EndSid", j);
    }
}

fn capability(o: &mut Out, v: &[u8]) {
    let id = Ipv4Addr::from(be32(v, 0));
    let f = v[4];
    line!(o, 0, "Router Capability: {id} , D:{}, S:{}", on(f, 2), on(f, 1));
    o.set("routerCapability", json!({"id": id.to_string(), "flagD": f & 2 != 0, "flagS": f & 1 != 0}));
    let subs = Tlvs(&v[5..]);
    // Range and first label: the first descriptor counts.
    let block = |v: &[u8]| {
        let mut r = Rd(v);
        let (flags, range, _, n) = (r.u8()?, r.u24()?, r.u8()?, r.u8()?);
        Some((flags, range, label_or_index(r.take(n as usize)?)?))
    };
    if let Some((flags, range, base)) = subs.of(2).find_map(block) {
        line!(o, 2, "Segment Routing: I:{} V:{}, Global Block Base: {base} Range: {range}", on(flags, 0x80), on(flags, 0x40));
        o.set("segmentRoutingGb", json!({"ipv4": flags & 0x80 != 0, "ipv6": flags & 0x40 != 0, "globalBlockBase": base, "globalBlockRange": range}));
    }
    if let Some((_, range, base)) = subs.of(22).find_map(block) {
        line!(o, 2, "SR Local Block Base: {base} Range: {range}");
        o.set("segmentRoutingLb", json!({"globalBlockBase": base, "globalBlockRange": range}));
    }
    let mut algos: Vec<u8> = subs.of(19).flatten().copied().collect();
    algos.sort_unstable();
    algos.dedup();
    if !algos.is_empty() {
        line!(o, 2, "SR Algorithm:");
        algos.iter().for_each(|a| line!(o, 4, "{a}: {}", algorithm(*a)));
        o.set("segmentRoutingAlgorithm", algos.iter().map(|a| (a.to_string(), json!(if *a == 0 { "SPF" } else { "Strict SPF" }))).collect::<Map<_, _>>());
    }
    if let Some(msd) = subs.of(23).flat_map(|v| v.chunks_exact(2)).find(|c| c[0] == 1 && c[1] != 0).map(|c| c[1]) {
        line!(o, 2, "Node Maximum SID Depth: {msd}");
        o.set("msd", msd);
    }
    let mut fads: Vec<&[u8]> = subs.of(26).filter(|v| v.len() >= 4).collect();
    fads.sort_by_key(|v| v[0]);
    for v in fads {
        line!(o, 2, "Flex-Algo Definition: {}", v[0]);
        line!(o, 4, "Metric-Type: {}", v[1]);
        line!(o, 4, "Calc-Type: {}", v[2]);
        line!(o, 4, "Priority: {}", v[3]);
        let more = Tlvs(&v[4..]);
        for (t, what) in [(1, "Exclude-Any"), (2, "Include-Any"), (3, "Include-All")] {
            line!(o, 4, "{what}: {}", group(&more.of(t).next().map(words).unwrap_or_default(), 17));
        }
        let flags = more.of(4).next().and_then(|f| f.first()).copied().unwrap_or(0);
        line!(o, 4, "M-Flag: {}", on(flags, 0x80));
        if flags & 0x7f != 0 {
            line!(o, 4, "Flags: 0x{flags:x}");
        }
        if more.of(5).next().is_some() {
            line!(o, 4, "Exclude SRLG: Enabled");
        }
        if { more }.any(|x| !(1..=5).contains(&x.0)) {
            line!(o, 4, "Got an unsupported sub-TLV: Yes");
        }
    }
    if let Some(v) = subs.of(25).find(|v| v.len() >= 2) {
        line!(o, 2, "SRv6: O:{}", on(v[0], 0x40));
    }
}

/// Text (without indentation) and JSON of all TLVs, in FRR's order.
pub fn tlvs(all: Tlvs) -> (String, Map<String, Value>) {
    let mut o = Out::default();
    let o = &mut o;
    let by_mt = |t: u8| {
        let mut v: Vec<&[u8]> = all.of(t).filter(|v| v.len() >= 2).collect();
        v.sort_by_key(|v| be16(v, 0) & 0xfff);
        v.into_iter().map(move |v| (t, v))
    };
    let plain = |t: u8| all.of(t).map(move |v| (t, v));

    let protos: Vec<String> = all.of(T_PROTO).flatten().map(|p| nlpid(*p)).collect();
    if !protos.is_empty() {
        line!(o, 0, "Protocols Supported: {}", protos.join(", "));
        o.set("supportedProtocols", protos.iter().enumerate().map(|(i, p)| (i.to_string(), json!(p))).collect::<Map<_, _>>());
    }
    for v in all.of(T_AUTH).filter(|v| !v.is_empty()) {
        line!(o, 0, "Authentication:");
        o.set("testAuth", "ok");
        match v {
            [1, p @ ..] => {
                let p: String = String::from_utf8_lossy(p).chars().flat_map(|c| if c.is_control() { c.escape_default().collect::<Vec<_>>() } else { vec![c] }).collect();
                line!(o, 2, "Password: {p}");
                o.set("authPass", p);
            }
            [54, d @ ..] => {
                let d: String = d.iter().map(|b| format!("{b:02x}")).collect();
                line!(o, 2, "HMAC-MD5: {d}");
                o.set("authHmacMd5", d);
            }
            _ => {
                line!(o, 2, "Unknown ({})", v[0]);
                o.set("authUnknown", v[0]);
            }
        }
    }
    if let Some(v) = all.of(T_PURGE).find(|v| v.len() >= 7) {
        line!(o, 0, "Purge Originator Identification:");
        line!(o, 2, "Generator: {}", Id(&v[1..7]));
        let mut j = json!({"id": Id(&v[1..7]).to_string()});
        if let Some(s) = v.get(7..13) {
            line!(o, 2, "Received-From: {}", Id(s));
            j["recFrom"] = json!(Id(s).to_string());
        }
        o.set("purgeOriginator", j);
    }
    for a in all.of(T_AREA).filter_map(areas).flatten() {
        line!(o, 0, "Area Address: {}", Area(&a));
        o.set("areaAddr", Area(&a).to_string());
    }
    let mts: Vec<u16> = all.of(T_MT).flat_map(|v| v.chunks_exact(2)).map(|c| be16(c, 0)).collect();
    if mts.is_empty() && all.of(T_MT).next().is_some() {
        line!(o, 0, "MT Router Info: None");
        o.set("mtRouterInfo", Value::Null);
    }
    for m in mts {
        let (id, ol, att) = (m & 0xfff, m & 0x8000 != 0, m & 0x4000 != 0);
        line!(o, 0, "MT Router Info: {}{}{}", mt_name(id), if ol { " Overload" } else { "" }, if att { " Attached" } else { "" });
        o.push("mt", json!({"mtid": id, "mt-description": mt_name(id), "mtDescription": mt_text(id), "overloadBit": ol, "attachedbit": att}));
    }
    for (t, v) in plain(T_IS_NARROW) {
        let _ = is_reach(t, v, |r| {
            line!(o, 0, "IS Reachability: {} (Metric: {})", Id(&r.node), r.metric);
            o.push("oldReachStyle", json!({"isReach": Id(&r.node).to_string(), "metric": r.metric}));
        });
    }
    if let Some(n) = all.of(T_HOST).next().map(String::from_utf8_lossy) {
        line!(o, 0, "Hostname: {n}");
        o.set("hostname", n);
    }
    if let Some(a) = all.of(T_TE_ID).find(|v| v.len() >= 4).map(|v| Ipv4Addr::from(be32(v, 0))) {
        line!(o, 0, "TE Router ID: {a}");
        o.set("teRouterId", a.to_string());
    }
    if let Some(a) = all.of(T_TE_ID6).find_map(|v| Rd(v).u128()).map(Ipv6Addr::from) {
        line!(o, 0, "IPv6 TE Router ID: {a}");
        o.set("ipv6TeRouterId", a.to_string());
    }
    if let Some(v) = all.of(T_CAP).find(|v| v.len() >= 5) {
        capability(o, v);
    }
    for (t, v) in plain(T_IS).chain(by_mt(T_IS_MT)) {
        let _ = is_reach(t, v, |r| {
            let (std, name) = (r.mt == MT_STD, mt_text(r.mt));
            let kind = if std { "Extended" } else { "MT" };
            line!(o, 0, "{kind} Reachability: {} (Metric: {}){}{}", Id(&r.node), r.metric, if std { "" } else { " " }, if std { "" } else { &name });
            let j = o.inner(|o| {
                o.set("mtId", kind);
                o.set("id", Id(&r.node).to_string());
                o.set("metric", r.metric);
                if !std {
                    o.set("mtName", name.clone());
                }
                link_subs(o, 2, r.subs, r.mt);
            });
            o.push("extReach", j);
        });
    }
    inter_as(all, |a| {
        line!(o, 0, "Inter-AS Reachability: {} (Metric: {}) S:{}, D:{}", a.router, a.metric, u8::from(a.domain), u8::from(a.down));
        let j = o.inner(|o| {
            o.set("routerId", a.router.to_string());
            o.set("metric", a.metric);
            o.set("flagS", a.domain);
            o.set("flagD", a.down);
            link_subs(o, 2, a.subs, MT_STD);
        });
        o.push("interAsReach", j);
    });
    for (t, v) in plain(T_IP_INT).chain(plain(T_IP_EXT)) {
        let _ = ip_reach(t, v, |r| {
            line!(o, 0, "IP Reachability: {} (Metric: {})", r.prefix, r.metric);
            o.push("oldIpReachStyle", json!({"prefix": r.prefix.to_string(), "metric": r.metric}));
        });
    }
    for a in all.of(T_ADDR4).flat_map(|v| v.chunks_exact(4)).map(|c| Ipv4Addr::from(be32(c, 0))) {
        line!(o, 0, "IPv4 Interface Address: {a}");
        o.set("ipv4", a.to_string());
    }
    for (t, k, what) in [(T_ADDR6, "ipv6", ""), (T_GLOBAL6, "globalIpv6", "Global ")] {
        for a in all.of(t).flat_map(|v| v.chunks_exact(16)).filter_map(|c| Rd(c).u128()).map(Ipv6Addr::from) {
            line!(o, 0, "{what}IPv6 Interface Address: {a}");
            o.set(k, a.to_string());
        }
    }
    for (t, v) in plain(T_IP).chain(by_mt(T_IP_MT)).chain(plain(T_IP6)).chain(by_mt(T_IP6_MT)) {
        let _ = ip_reach(t, v, |r| ip_item(o, &r));
    }
    if let Some(v) = all.of(T_SPINE).find(|v| v.len() >= 2) {
        // A tier, if its flag is set, in the first four bits.
        let f = be16(v, 0);
        let mut j = json!({"flagLeaf": f & 1 != 0, "flagSpine": f & 2 != 0, "flagBackup": f & 4 != 0});
        line!(o, 0, "Spine-Leaf-Extension:");
        if f & 8 != 0 {
            let tier = if f >> 12 == 15 { "undefined".to_string() } else { (f >> 12).to_string() };
            line!(o, 2, "Tier: {tier}");
            j["tier"] = json!(tier);
        }
        let names: String = [(1, " LEAF"), (2, " SPINE"), (4, " BACKUP")].iter().filter(|n| f & n.0 != 0).map(|n| n.1).collect();
        line!(o, 2, "Flags:{names}");
        o.set("spineLeafExtension", j);
    }
    for (_, v) in by_mt(T_SRV6) {
        locators(o, v);
    }
    (std::mem::take(&mut o.text), std::mem::take(&mut o.json))
}

fn ip_item(o: &mut Out, r: &IpReach) {
    let (std, name) = (r.mt == MT_STD, mt_text(r.mt));
    let six = r.prefix.is_ipv6();
    let kind = match (six, std) {
        (false, true) => "Extended IP",
        (false, false) => "MT IP",
        (true, true) => "IPv6",
        (true, false) => "MT IPv6",
    };
    let mt = if std { String::new() } else { format!(" {name}") };
    let (down, ext) = (if r.down { " Down" } else { "" }, if r.external { " External" } else { "" });
    line!(o, 0, "{kind} Reachability: {} (Metric: {}){down}{ext}{mt}", r.prefix, r.metric);
    let j = o.inner(|o| {
        if six {
            o.set("mtId", if std { "" } else { "mt" });
            o.set("prefix", r.prefix.to_string());
            o.set("metric", r.metric);
        } else {
            o.set("mtId", if std { "Extended" } else { "MT" });
            o.set("ipReach", r.prefix.to_string());
            o.set("ipReachMetric", r.metric);
        }
        o.set("down", r.down);
        if six {
            o.set("external", r.external);
        }
        if !std {
            if six {
                o.set("mt-name", name.clone());
            }
            o.set("mtName", name);
        }
        if !r.subs.is_empty() {
            line!(o, 2, "Subtlvs:");
            let x = o.inner(|o| prefix_subs(o, 4, r.subs, false));
            o.set("subtlvs", x);
        }
    });
    o.push(if six { "ipv6Reach" } else { "extIpReach" }, j);
}

fn locators(o: &mut Out, v: &[u8]) -> Option<()> {
    let mut r = Rd(v);
    let mt = r.u16()? & 0xfff;
    while !r.is_empty() {
        let (metric, flags, algo, len) = (r.u32()?, r.u8()?, r.u8()?, r.u8()?);
        if len > 128 {
            return None;
        }
        let mut a = [0; 16];
        let n = (len as usize).div_ceil(8);
        a[..n].copy_from_slice(r.take(n)?);
        let p = Prefix::v6(u128::from_be_bytes(a), len);
        let n = r.u8()?;
        let subs = r.take(n as usize)?;
        line!(o, 0, "SRv6 Locator: {p} (Metric: {metric}){} {}", if flags & 0x80 != 0 { " D-flag" } else { "" }, mt_text(mt));
        let j = o.inner(|o| {
            o.set("mtId", mt);
            o.set("prefix", p.to_string());
            o.set("metric", metric);
            o.set("flagD", flags & 0x80 != 0);
            o.set("algorithm", algo);
            o.set("MTName", mt_text(mt));
            if !subs.is_empty() {
                line!(o, 2, "Sub-TLVs:");
                let x = o.inner(|o| prefix_subs(o, 4, subs, true));
                o.set("subtlvs", x);
            }
        });
        o.set("srv6Locator", j);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        assert_eq!(group(&[5, 0, 1], 3), "0x00000001 00000000 00000005 ");
        assert_eq!((bits(&[5, 1], 0), bits(&[0], 0)), ("0, 2, 32".into(), "not-set".into()));
    }

    #[test]
    fn garbage_is_no_danger() {
        let mut r = igp::timer::Rng::new(9);
        for _ in 0..100_000 {
            let mut b = vec![];
            for _ in 0..r.u32() % 5 {
                let t = [2, 13, 22, 27, 128, 135, 150, 222, 229, 236, 242][r.u32() as usize % 11];
                // Often with sub-TLVs of a likely type.
                let n = 6 + r.u32() as usize % 40;
                let mut v: Vec<u8> = (0..n).map(|_| if r.u32() % 3 == 0 { r.u32() as u8 } else { (r.u32() % 45) as u8 }).collect();
                if t == 242 || t == 22 {
                    let at = if t == 22 { 10 } else { 5 };
                    v.resize(at, 0);
                    let sub: Vec<u8> = (0..r.u32() % 60).map(|_| (r.u32() % 48) as u8).collect();
                    if t == 22 {
                        v.push(sub.len() as u8);
                    }
                    v.extend(sub);
                }
                put_tlv(&mut b, t, &v);
            }
            tlvs(Tlvs(&b));
        }
    }
}
