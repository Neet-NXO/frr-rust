//! `link-params` of interfaces and `affinity-map`: attributes of links for
//! traffic engineering and flexible algorithms. All protocols read the same lines.

use crate::cfg::Node;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Bandwidths are in bytes/s, as bits of an IEEE float: what is sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkParams {
    pub metric: Option<u32>,
    pub max_bw: Option<u32>,
    pub max_rsv_bw: Option<u32>,
    pub unrsv_bw: BTreeMap<u8, u32>,
    pub admin_group: Option<u32>,
    /// Names of an affinity map.
    pub affinity: Vec<String>,
    pub mode: AffinityMode,
    /// A router in another AS.
    pub neighbor: Option<(Ipv4Addr, u32)>,
    /// Average, minimum and maximum.
    pub delay: Option<(u32, Option<(u32, u32)>)>,
    pub delay_variation: Option<u32>,
    pub loss: Option<u32>,
    pub res_bw: Option<u32>,
    pub ava_bw: Option<u32>,
    pub use_bw: Option<u32>,
}

/// In which form affinities are announced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AffinityMode {
    Standard,
    #[default]
    Extended,
    Both,
}

/// Bit positions by name.
pub type AffinityMap = BTreeMap<String, u16>;

/// What a link has in the end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkAttrs {
    pub params: LinkParams,
    pub max_bw: u32,
    pub max_rsv_bw: u32,
    pub unrsv_bw: [u32; 8],
    pub admin_group: Option<u32>,
    /// Extended administrative group (RFC 7308); empty if there is none.
    pub ext_group: Vec<u32>,
}

/// Words that a group of bits needs.
pub fn group<'a>(bits: impl IntoIterator<Item = &'a u16>) -> Vec<u32> {
    let mut v = vec![];
    for b in bits {
        let i = *b as usize / 32;
        if v.len() <= i {
            v.resize(i + 1, 0);
        }
        v[i] |= 1 << (b % 32);
    }
    v
}

/// The group of the affinities that the map knows.
pub fn named<'a>(names: impl IntoIterator<Item = &'a String>, map: &AffinityMap) -> Vec<u32> {
    group(names.into_iter().filter_map(|n| map.get(n)))
}

/// `affinity-map NAME bit-position N`
pub fn affinity_map(w: &[&str]) -> Option<(String, u16)> {
    match w {
        ["affinity-map", n, "bit-position", b] => Some((n.to_string(), b.parse().ok().filter(|b| *b < 1024)?)),
        _ => None,
    }
}

impl LinkParams {
    /// The lines inside of `link-params`.
    pub fn parse(n: &Node) -> Result<LinkParams, String> {
        Self::lines(n.kids.iter().map(|k| &k.line[..]))
    }

    pub fn lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<LinkParams, String> {
        let mut l = LinkParams::default();
        for k in lines {
            l.line(&k.split(' ').collect::<Vec<_>>()).map_err(|e| format!("{k}: {e}"))?;
        }
        Ok(l)
    }

    fn line(&mut self, w: &[&str]) -> Result<(), String> {
        let bw = |s: &str| s.parse::<f32>().map(f32::to_bits).map_err(|_| "expected a bandwidth".to_string());
        let num = |s: &str, max: u32| s.parse().ok().filter(|n| *n <= max).ok_or_else(|| format!("'{s}' is not a number up to {max}"));
        let usec = |s| num(s, 0xff_ffff);
        match w {
            ["enable"] => {}
            ["metric", n] => self.metric = Some(num(n, u32::MAX)?),
            ["max-bw", b] => self.max_bw = Some(bw(b)?),
            ["max-rsv-bw", b] => self.max_rsv_bw = Some(bw(b)?),
            ["unrsv-bw", c, b] => drop(self.unrsv_bw.insert(num(c, 7)? as u8, bw(b)?)),
            ["admin-grp", g] => {
                let n = g.strip_prefix("0x").map_or_else(|| g.parse(), |h| u32::from_str_radix(h, 16));
                self.admin_group = Some(n.map_err(|_| "expected a number")?);
            }
            ["affinity", names @ ..] if !names.is_empty() => self.affinity.extend(names.iter().map(|n| n.to_string())),
            ["affinity-mode", "standard"] => self.mode = AffinityMode::Standard,
            ["affinity-mode", "extended"] => self.mode = AffinityMode::Extended,
            ["affinity-mode", "both"] => self.mode = AffinityMode::Both,
            ["neighbor", a, "as", n] => self.neighbor = Some((a.parse().map_err(|_| "expected A.B.C.D")?, num(n, u32::MAX)?)),
            ["delay", d] => self.delay = Some((usec(d)?, None)),
            ["delay", d, "min", a, "max", b] => {
                let (d, a, b) = (usec(d)?, usec(a)?, usec(b)?);
                if a > d || b < d {
                    return Err("the average delay is not between minimum and maximum".into());
                }
                self.delay = Some((d, Some((a, b))));
            }
            ["delay-variation", d] => self.delay_variation = Some(usec(d)?),
            // In units of 0.000003 %.
            ["packet-loss", p] => self.loss = Some((p.parse::<f32>().map_err(|_| "expected a percentage")? / 0.000003).min(0xff_ffff as f32) as u32),
            ["res-bw", b] => self.res_bw = Some(bw(b)?),
            ["ava-bw", b] => self.ava_bw = Some(bw(b)?),
            ["use-bw", b] => self.use_bw = Some(bw(b)?),
            _ => return Err("unknown command".into()),
        }
        Ok(())
    }

    /// With the defaults for a link of this speed, in Mbit/s.
    pub fn resolve(&self, speed: Option<u32>, map: &AffinityMap) -> LinkAttrs {
        let default = (speed.filter(|s| *s > 0).unwrap_or(10_000) as f32 * 1e6 / 8.0).to_bits();
        let bits = named(&self.affinity, map);
        let mut admin = self.admin_group;
        if self.mode != AffinityMode::Extended && bits.first().is_some_and(|b| *b != 0) {
            admin = Some(admin.unwrap_or(0) | bits[0]);
        }
        let mut unrsv = [default; 8];
        self.unrsv_bw.iter().for_each(|(c, b)| unrsv[*c as usize & 7] = *b);
        LinkAttrs {
            params: self.clone(),
            max_bw: self.max_bw.unwrap_or(default),
            max_rsv_bw: self.max_rsv_bw.unwrap_or(default),
            unrsv_bw: unrsv,
            admin_group: admin,
            ext_group: if self.mode == AffinityMode::Standard { vec![] } else { bits },
        }
    }
}

impl LinkAttrs {
    /// Does the link belong to any, and to all, of the groups?
    pub fn colors(&self) -> Vec<u32> {
        merge(self.admin_group, self.ext_group.iter().copied())
    }

    /// For `show interface`, as text and as JSON.
    pub fn describe(&self) -> (String, Value) {
        let p = &self.params;
        let mut s = String::from("  Traffic Engineering Link Parameters:\n");
        let mut j = Map::new();
        let mut one = |text: String, key: &str, v: Value| {
            let _ = writeln!(s, "    {text}");
            j.insert(key.into(), v);
        };
        let bytes = |b: u32| (g(f32::from_bits(b)), json!(f32::from_bits(b) as f64));
        if let Some(m) = p.metric {
            one(format!("TE metric {m}"), "teMetric", json!(m));
        }
        let (t, v) = bytes(self.max_bw);
        one(format!("Maximum Bandwidth {t} (Byte/s)"), "maximumBandwidth", v);
        let (t, v) = bytes(self.max_rsv_bw);
        one(format!("Maximum Reservable Bandwidth {t} (Byte/s)"), "maximumReservableBandwidth", v);
        let all: Vec<(String, Value)> = self.unrsv_bw.iter().map(|b| bytes(*b)).collect();
        let pairs: Vec<String> = [0, 2, 4, 6].map(|i| format!("\n      [{i}]: {} (Bytes/sec),\t[{}]: {} (Bytes/sec)", all[i].0, i + 1, all[i + 1].0)).into();
        let classes = all.into_iter().enumerate().map(|(i, b)| (format!("classType{i}"), b.1)).collect();
        one(format!("Unreserved Bandwidth per Class Type in Byte/s:{}", pairs.concat()), "unreservedBandwidth", Value::Object(classes));
        if let Some(a) = self.admin_group {
            one(format!("Administrative Group: 0x{a:x}"), "administrativeGroup", json!(a));
        }
        if !self.ext_group.is_empty() {
            let words: Vec<String> = self.ext_group.iter().map(|w| format!("0x{w:08x}")).collect();
            one(format!("Extended Administrative Group: {}", words.join(" ")), "extendedAdministrativeGroup", json!(words));
        }
        if !p.affinity.is_empty() {
            one(format!("Affinities: {}", p.affinity.join(" ")), "affinities", json!(p.affinity));
        }
        if let Some((d, range)) = p.delay {
            let more = range.map_or(String::new(), |(a, b)| format!(" Min: {a} (micro-sec.) Max: {b} (micro-sec.)"));
            one(format!("Link Delay Average: {d} (micro-sec.){more}"), "linkDelayAverage", json!(d));
        }
        if let Some(v) = p.delay_variation {
            one(format!("Link Delay Variation {v} (micro-sec.)"), "linkDelayVariation", json!(v));
        }
        if let Some(l) = p.loss {
            let l = l as f64 * 0.000003;
            one(format!("Link Packet Loss {l:.6} (in %)"), "linkPacketLoss", json!(l));
        }
        for (what, key, v) in [("Available", "availableBandwidth", p.ava_bw), ("Residual", "residualBandwidth", p.res_bw), ("Utilized", "utilizedBandwidth", p.use_bw)] {
            if let Some((t, v)) = v.map(bytes) {
                one(format!("{what} Bandwidth {t} (Byte/s)"), key, v);
            }
        }
        if let Some((a, n)) = p.neighbor {
            one(format!("Neighbor ASBR IP: {a} AS: {n}"), "neighborAsbrIp", json!(a.to_string()));
            j.insert("neighborAsbrAs".into(), json!(n));
        }
        if let Some((_, Some((a, b)))) = p.delay {
            j.insert("linkDelayMinimum".into(), json!(a));
            j.insert("linkDelayMaximum".into(), json!(b));
        }
        (s, Value::Object(j))
    }
}

/// Both forms of the group in one.
pub fn merge(admin: Option<u32>, ext: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let mut v: Vec<u32> = ext.into_iter().collect();
    if let Some(a) = admin.filter(|a| *a != 0) {
        if v.is_empty() {
            v.push(0);
        }
        v[0] |= a;
    }
    v
}

pub fn match_any(want: &[u32], have: &[u32]) -> bool {
    want.iter().zip(have).any(|(a, b)| a & b != 0)
}

pub fn match_all(want: &[u32], have: &[u32]) -> bool {
    want.iter().enumerate().all(|(i, w)| w & !have.get(i).copied().unwrap_or(0) == 0)
}

/// `%g` of C.
pub fn g(x: f32) -> String {
    let x = x as f64;
    if x == 0.0 || !x.is_finite() {
        return if x == 0.0 { "0".into() } else { x.to_string().to_lowercase() };
    }
    let e = format!("{x:.5e}");
    let (m, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let trim = |s: &str| if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_string() } else { s.to_string() };
    if !(-4..6).contains(&exp) {
        let sign = if exp < 0 { '-' } else { '+' };
        return format!("{}e{sign}{:02}", trim(m), exp.abs());
    }
    trim(&format!("{x:.*}", (5 - exp) as usize))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_like_c() {
        let f = [0.0, 1.25e8, 1e5, 123_456.0, 1_234_567.0, 0.5, 0.000_03, 100.0];
        assert_eq!(f.map(g), ["0", "1.25e+08", "100000", "123456", "1.23457e+06", "0.5", "3e-05", "100"]);
    }

    #[test]
    fn affinities() {
        let map: AffinityMap = [("red".to_string(), 1), ("far".to_string(), 40)].into();
        let mut l = LinkParams::default();
        l.line(&["affinity", "red", "far", "what"]).unwrap();
        assert_eq!((l.resolve(None, &map).admin_group, l.resolve(None, &map).ext_group), (None, vec![2, 256]));
        l.line(&["affinity-mode", "both"]).unwrap();
        assert_eq!(l.resolve(None, &map).colors(), [2, 256]);
        assert_eq!(l.resolve(None, &map).admin_group, Some(2));
        assert!(match_any(&[0, 256], &[2, 256]) && !match_any(&[0, 256], &[2]));
        assert!(match_all(&[2], &[2, 256]) && !match_all(&[2, 1], &[2, 256]) && match_all(&[], &[]));
        assert_eq!(f32::from_bits(l.resolve(Some(1000), &map).max_bw), 1.25e8);
        assert!(l.line(&["delay", "5", "min", "6", "max", "7"]).is_err());
    }
}
