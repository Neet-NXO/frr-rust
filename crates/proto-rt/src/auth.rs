//! Digests used to authenticate packets.

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

pub fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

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
    /// The digest without a key.
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        fn go<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            parts.iter().for_each(|p| d.update(p));
            d.finalize().to_vec()
        }
        match self {
            Algo::Md5 => go::<Md5>(parts),
            Algo::Sha1 => go::<Sha1>(parts),
            Algo::Sha256 => go::<Sha256>(parts),
            Algo::Sha384 => go::<Sha384>(parts),
            Algo::Sha512 => go::<Sha512>(parts),
        }
    }
    /// HMAC.
    pub fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! go {
            ($d:ty) => {{
                let mut m = <Hmac<$d> as KeyInit>::new_from_slice(key).expect("any key length works");
                parts.iter().for_each(|p| m.update(p));
                m.finalize().into_bytes().to_vec()
            }};
        }
        match self {
            Algo::Md5 => go!(Md5),
            Algo::Sha1 => go!(Sha1),
            Algo::Sha256 => go!(Sha256),
            Algo::Sha384 => go!(Sha384),
            Algo::Sha512 => go!(Sha512),
        }
    }
}

/// Compare without revealing by the time taken where the difference is.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq::constant_time_eq(a, b)
}

#[test]
fn digests() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(&md5(&[b"a", b"bc"])),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    // RFC 2202, test case 2.
    assert_eq!(
        hex(&Algo::Md5.mac(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
        "750c783e6ab0b503eaa86e310a5db738"
    );
    assert!(equal(b"ab", b"ab") && !equal(b"ab", b"ac") && !equal(b"a", b"ab"));
}
