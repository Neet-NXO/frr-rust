//! Text of long tables. `format!` takes several times as long for these few things, and a
//! table can have millions of them.

use std::fmt::{NumBuffer, Write};
use std::net::IpAddr;

pub fn number(o: &mut String, n: u32) {
    o.push_str(n.format_into(&mut NumBuffer::new()));
}

/// Like `{n:>width$}`.
pub fn right(o: &mut String, n: u32, width: usize) {
    let mut b = NumBuffer::new();
    let s = n.format_into(&mut b);
    spaces(o, width.saturating_sub(s.len()));
    o.push_str(s);
}

pub fn spaces(o: &mut String, mut n: usize) {
    const SOME: &str = "                                ";
    while n > 0 {
        let k = n.min(SOME.len());
        o.push_str(&SOME[..k]);
        n -= k;
    }
}

pub fn octets(o: &mut String, a: [u8; 4]) {
    for (i, b) in a.into_iter().enumerate() {
        if i > 0 {
            o.push('.');
        }
        number(o, b.into());
    }
}

pub fn address(o: &mut String, a: IpAddr) {
    match a {
        IpAddr::V4(a) => octets(o, a.octets()),
        IpAddr::V6(a) => drop(write!(o, "{a}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_format_does_it() {
        let mut o = String::new();
        for n in [0, 7, 10, 99, 100, 65_535, u32::MAX] {
            for w in [0, 1, 3, 10, 40] {
                o.clear();
                right(&mut o, n, w);
                assert_eq!(o, format!("{n:>w$}"));
            }
            o.clear();
            octets(&mut o, n.to_be_bytes());
            assert_eq!(o, std::net::Ipv4Addr::from(n).to_string());
        }
        for a in ["::", "2001:db8::1", "::ffff:1.2.3.4", "0.0.0.0", "255.254.100.9"] {
            o.clear();
            address(&mut o, a.parse().unwrap());
            assert_eq!(o, a);
        }
    }
}
