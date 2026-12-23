//! Digests used to authenticate packets.

use hmac::{Hmac, Mac};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HmacAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HmacAlgo {
    pub fn len(self) -> usize {
        match self {
            HmacAlgo::Md5 => 16,
            HmacAlgo::Sha1 => 20,
            HmacAlgo::Sha256 => 32,
            HmacAlgo::Sha384 => 48,
            HmacAlgo::Sha512 => 64,
        }
    }
    pub fn is_empty(self) -> bool {
        false
    }
    pub fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! go {
            ($d:ty) => {{
                let mut m = <Hmac<$d> as Mac>::new_from_slice(key).expect("any key length works");
                parts.iter().for_each(|p| m.update(p));
                m.finalize().into_bytes().to_vec()
            }};
        }
        match self {
            HmacAlgo::Md5 => go!(Md5),
            HmacAlgo::Sha1 => go!(Sha1),
            HmacAlgo::Sha256 => go!(Sha256),
            HmacAlgo::Sha384 => go!(Sha384),
            HmacAlgo::Sha512 => go!(Sha512),
        }
    }
}

/// Compare without revealing by the time taken where the difference is.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y))) == 0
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
        hex(&HmacAlgo::Md5.mac(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
        "750c783e6ab0b503eaa86e310a5db738"
    );
    assert!(equal(b"ab", b"ab") && !equal(b"ab", b"ac") && !equal(b"a", b"ab"));
}
