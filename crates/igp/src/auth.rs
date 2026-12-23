//! Message digests.

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algo {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Algo {
    /// `None` for a key without a digest.
    pub fn of(a: filter::Algo) -> Option<Algo> {
        Some(match a {
            filter::Algo::Null | filter::Algo::Clear => return None,
            filter::Algo::Md5 => Algo::Md5,
            filter::Algo::HmacSha1 => Algo::Sha1,
            filter::Algo::HmacSha256 => Algo::Sha256,
            filter::Algo::HmacSha384 => Algo::Sha384,
            filter::Algo::HmacSha512 => Algo::Sha512,
        })
    }
    pub fn parse(s: &str) -> Option<Algo> {
        filter::Algo::parse(s).and_then(Algo::of)
    }
    pub fn len(self) -> usize {
        match self {
            Algo::Md5 => 16,
            Algo::Sha1 => 20,
            Algo::Sha256 => 32,
            Algo::Sha384 => 48,
            Algo::Sha512 => 64,
        }
    }
    pub fn is_empty(self) -> bool {
        false
    }
}

pub fn hash(a: Algo, parts: &[&[u8]]) -> Vec<u8> {
    fn go<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut d = D::new();
        parts.iter().for_each(|p| d.update(p));
        d.finalize().to_vec()
    }
    match a {
        Algo::Md5 => go::<Md5>(parts),
        Algo::Sha1 => go::<sha1::Sha1>(parts),
        Algo::Sha256 => go::<sha2::Sha256>(parts),
        Algo::Sha384 => go::<sha2::Sha384>(parts),
        Algo::Sha512 => go::<sha2::Sha512>(parts),
    }
}

pub fn hmac(a: Algo, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    macro_rules! go {
        ($t:ty) => {{
            let mut m = <Hmac<$t> as Mac>::new_from_slice(key).expect("any key length is valid");
            parts.iter().for_each(|p| m.update(p));
            m.finalize().into_bytes().to_vec()
        }};
    }
    match a {
        Algo::Md5 => go!(Md5),
        Algo::Sha1 => go!(sha1::Sha1),
        Algo::Sha256 => go!(sha2::Sha256),
        Algo::Sha384 => go!(sha2::Sha384),
        Algo::Sha512 => go!(sha2::Sha512),
    }
}

/// Compare without telling by timing where the difference is.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |x, (a, b)| x | (a ^ b)) == 0
}

/// `n` bytes of the Apad pattern of RFC 5709 and RFC 7166.
pub fn apad(n: usize) -> Vec<u8> {
    [0x87, 0x8f, 0xe1, 0xf3].into_iter().cycle().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn vectors() {
        // RFC 2202 and RFC 4231, test case 2.
        let d: &[&[u8]] = &[b"what do ya want ", b"for nothing?"];
        assert_eq!(hex(&hmac(Algo::Md5, b"Jefe", d)), "750c783e6ab0b503eaa86e310a5db738");
        assert_eq!(hex(&hmac(Algo::Sha1, b"Jefe", d)), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        assert!(hex(&hmac(Algo::Sha256, b"Jefe", d)).starts_with("5bdcc146bf60754e6a042426089575c7"));
        assert_eq!(hex(&hash(Algo::Md5, &[b"abc"])), "900150983cd24fb0d6963f7d28e17f72");
    }
}
