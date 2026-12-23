//! AS_PATH operations on the canonical (4-octet ASN) wire form.

use crate::blob::Blob;

pub const SET: u8 = 1;
pub const SEQ: u8 = 2;
pub const CONFED_SEQ: u8 = 3;
pub const CONFED_SET: u8 = 4;
pub const AS_TRANS: u32 = 23456;

/// Iterate over (segment type, packed 4-octet ASNs).
pub fn segments(mut p: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        if p.len() < 2 {
            return None;
        }
        let n = p[1] as usize * 4;
        let t = p[0];
        let s = p.get(2..2 + n)?;
        p = &p[2 + n..];
        Some((t, s))
    })
}

fn asns(s: &[u8]) -> impl DoubleEndedIterator<Item = u32> + '_ {
    s.chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

pub fn all_asns(p: &[u8]) -> impl Iterator<Item = u32> + '_ {
    segments(p).flat_map(|(_, s)| asns(s))
}

/// Parse a received AS_PATH into canonical form. `None` when malformed.
pub fn parse(mut p: &[u8], as4: bool) -> Option<Vec<u8>> {
    let w = if as4 { 4 } else { 2 };
    let mut out = Vec::with_capacity(if as4 { p.len() } else { p.len() * 2 });
    while !p.is_empty() {
        if p.len() < 2 {
            return None;
        }
        let (t, n) = (p[0], p[1] as usize);
        if !(1..=4).contains(&t) || n == 0 || p.len() < 2 + n * w {
            return None;
        }
        out.extend_from_slice(&p[..2]);
        let body = &p[2..2 + n * w];
        if as4 {
            out.extend_from_slice(body);
        } else {
            for c in body.chunks_exact(2) {
                out.extend_from_slice(&[0, 0, c[0], c[1]]);
            }
        }
        p = &p[2 + n * w..];
    }
    // AS 0 is never valid (RFC 7607).
    if all_asns(&out).any(|a| a == 0) {
        return None;
    }
    Some(out)
}

/// Encode with 2-octet ASNs; returns true if AS_TRANS had to be used.
pub fn encode_as2(p: &[u8], out: &mut Vec<u8>) -> bool {
    let mut lossy = false;
    for (t, s) in segments(p) {
        out.push(t);
        out.push((s.len() / 4) as u8);
        for a in asns(s) {
            let v = u16::try_from(a).unwrap_or_else(|_| {
                lossy = true;
                AS_TRANS as u16
            });
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
    lossy
}

/// Path length for the decision process (sets count 1, confederation segments 0).
pub fn length(p: &[u8]) -> u32 {
    segments(p)
        .map(|(t, s)| match t {
            SEQ => (s.len() / 4) as u32,
            SET => 1,
            _ => 0,
        })
        .sum()
}

pub fn confed_length(p: &[u8]) -> u32 {
    segments(p)
        .map(|(t, s)| match t {
            CONFED_SEQ => (s.len() / 4) as u32,
            CONFED_SET => 1,
            _ => 0,
        })
        .sum()
}

/// First AS of the path, skipping confederation segments. 0 = none.
pub fn neighbor_as(p: &[u8]) -> u32 {
    for (t, s) in segments(p) {
        match t {
            SEQ => return asns(s).next().unwrap_or(0),
            SET => return 0,
            _ => {}
        }
    }
    0
}

/// Leftmost AS including confederation segments (for enforce-first-as).
pub fn first_as(p: &[u8]) -> Option<u32> {
    segments(p).next().and_then(|(t, s)| if t == SEQ || t == CONFED_SEQ { asns(s).next() } else { None })
}

pub fn origin_as(p: &[u8]) -> Option<u32> {
    match segments(p).last() {
        Some((SEQ, s)) => asns(s).next_back(),
        _ => None,
    }
}

pub fn count(p: &[u8], asn: u32) -> usize {
    all_asns(p).filter(|a| *a == asn).count()
}

pub fn has_set(p: &[u8]) -> bool {
    segments(p).any(|(t, _)| t == SET || t == CONFED_SET)
}

/// RFC 9774: the path without AS_SET and AS_CONFED_SET.
pub fn drop_sets(p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len());
    for (t, s) in segments(p).filter(|x| x.0 == SEQ || x.0 == CONFED_SEQ) {
        out.push(t);
        out.push((s.len() / 4) as u8);
        out.extend_from_slice(s);
    }
    out
}

/// Prepend `asn` `n` times in a segment of type `t`.
pub fn prepend(p: &[u8], asn: u32, n: usize, t: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len() + 2 + n * 4);
    let (mut existing, mut rest) = (&[][..], p);
    if p.len() >= 2 && p[0] == t && p[1] as usize + n <= 255 {
        let l = p[1] as usize * 4;
        existing = &p[2..2 + l];
        rest = &p[2 + l..];
    }
    let mut left = n;
    while left > 255 {
        out.extend_from_slice(&[t, 255]);
        for _ in 0..255 {
            out.extend_from_slice(&asn.to_be_bytes());
        }
        left -= 255;
    }
    if left + existing.len() / 4 > 0 {
        out.push(t);
        out.push((left + existing.len() / 4) as u8);
        for _ in 0..left {
            out.extend_from_slice(&asn.to_be_bytes());
        }
        out.extend_from_slice(existing);
    }
    out.extend_from_slice(rest);
    out
}

/// Keep/replace every ASN through `f`; `None` removes it.
pub fn map(p: &[u8], mut f: impl FnMut(u32) -> Option<u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len());
    for (t, s) in segments(p) {
        let v: Vec<u32> = asns(s).filter_map(&mut f).collect();
        if v.is_empty() {
            continue;
        }
        out.push(t);
        out.push(v.len() as u8);
        for a in v {
            out.extend_from_slice(&a.to_be_bytes());
        }
    }
    out
}

pub fn strip_confed(p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len());
    for (t, s) in segments(p) {
        if t == SEQ || t == SET {
            out.push(t);
            out.push((s.len() / 4) as u8);
            out.extend_from_slice(s);
        }
    }
    out
}

pub fn is_private(a: u32) -> bool {
    (64512..=65534).contains(&a) || (4_200_000_000..=4_294_967_294).contains(&a)
}

/// RFC 6793 4.2.3: merge AS_PATH learned from an OLD speaker with AS4_PATH.
pub fn merge_as4(path: &[u8], as4: &[u8]) -> Vec<u8> {
    let count = |p: &[u8]| -> usize { length(p) as usize };
    let (n, m) = (count(path), count(as4));
    if n < m {
        return path.to_vec();
    }
    let mut keep = n - m;
    let mut out = Vec::new();
    for (t, s) in segments(path) {
        if t == CONFED_SEQ || t == CONFED_SET {
            out.push(t);
            out.push((s.len() / 4) as u8);
            out.extend_from_slice(s);
            continue;
        }
        if keep == 0 {
            break;
        }
        let l = s.len() / 4;
        let k = if t == SET { l } else { l.min(keep) };
        out.push(t);
        out.push(k as u8);
        out.extend_from_slice(&s[..k * 4]);
        keep -= if t == SET { 1 } else { k };
    }
    out.extend_from_slice(as4);
    // Merge adjacent sequences so the result is canonical.
    normalize(&out)
}

pub fn normalize(p: &[u8]) -> Vec<u8> {
    let mut segs: Vec<(u8, Vec<u8>)> = Vec::new();
    for (t, s) in segments(p) {
        match segs.last_mut() {
            Some((lt, l)) if *lt == SEQ && t == SEQ && (l.len() + s.len()) / 4 <= 255 => l.extend_from_slice(s),
            _ => segs.push((t, s.to_vec())),
        }
    }
    let mut out = Vec::with_capacity(p.len());
    for (t, s) in segs {
        out.push(t);
        out.push((s.len() / 4) as u8);
        out.extend_from_slice(&s);
    }
    out
}

pub fn from_seq(a: &[u32]) -> Blob {
    let mut v = Vec::new();
    for c in a.chunks(255) {
        v.push(SEQ);
        v.push(c.len() as u8);
        for x in c {
            v.extend_from_slice(&x.to_be_bytes());
        }
    }
    Blob::new(&v)
}

pub fn to_string(p: &[u8]) -> String {
    to_text(p, Default::default())
}

pub fn to_text(p: &[u8], n: crate::config::AsNotation) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    for (t, s) in segments(p) {
        if !o.is_empty() {
            o.push(' ');
        }
        let (open, sep, close) = match t {
            SET => ("{", ",", "}"),
            CONFED_SEQ => ("(", " ", ")"),
            CONFED_SET => ("[", ",", "]"),
            _ => ("", " ", ""),
        };
        o.push_str(open);
        for (i, a) in asns(s).enumerate() {
            if i > 0 {
                o.push_str(sep);
            }
            match n {
                crate::config::AsNotation::Plain => {
                    let _ = write!(o, "{a}");
                }
                n => o.push_str(&n.show(a)),
            }
        }
        o.push_str(close);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn basics() {
        let p = from_seq(&[65001, 100, 200]);
        assert_eq!(length(&p), 3);
        assert_eq!(neighbor_as(&p), 65001);
        let q = prepend(&p, 7, 2, SEQ);
        assert_eq!(to_string(&q), "7 7 65001 100 200");
        assert_eq!(to_string(&prepend(&[], 7, 1, SEQ)), "7");
        assert_eq!(to_string(&map(&q, |a| (!is_private(a)).then_some(a))), "7 7 100 200");
        assert_eq!(origin_as(&q), Some(200));
        // prepend across the 255 limit
        let long = from_seq(&vec![1; 255]);
        assert_eq!(length(&prepend(&long, 9, 3, SEQ)), 258);
    }
    #[test]
    fn as4_merge() {
        let mut two = Vec::new();
        assert!(encode_as2(&from_seq(&[10, 400000, 20]), &mut two));
        let p = parse(&two, false).unwrap();
        assert_eq!(to_string(&p), "10 23456 20");
        assert_eq!(to_string(&merge_as4(&p, &from_seq(&[400000, 20]))), "10 400000 20");
    }
    #[test]
    fn malformed() {
        assert!(parse(&[2, 2, 0, 0, 0, 1], true).is_none());
        assert!(parse(&[9, 1, 0, 0, 0, 1], true).is_none());
        assert!(parse(&[2, 1, 0, 0, 0, 0], true).is_none());
        assert!(parse(&[2, 0], true).is_none());
        assert!(parse(&[], true).is_some());
    }
}
