//! Message digests and key chains.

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
    pub fn parse(s: &str) -> Option<Algo> {
        Some(match s {
            "md5" => Algo::Md5,
            "hmac-sha-1" => Algo::Sha1,
            "hmac-sha-256" => Algo::Sha256,
            "hmac-sha-384" => Algo::Sha384,
            "hmac-sha-512" => Algo::Sha512,
            _ => return None,
        })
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

/// Seconds since 1970, `None` for no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lifetime {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

impl Lifetime {
    pub fn contains(&self, t: i64) -> bool {
        self.start.is_none_or(|s| t >= s) && self.end.is_none_or(|e| t < e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub id: u32,
    pub secret: String,
    pub algo: Option<Algo>,
    pub accept: Lifetime,
    pub send: Lifetime,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyChain(pub Vec<Key>);

impl KeyChain {
    /// The key to send with at Unix time `t`.
    pub fn send(&self, t: i64) -> Option<&Key> {
        self.0.iter().find(|k| !k.secret.is_empty() && k.send.contains(t))
    }
    /// The key `id` if it is accepted at `t`.
    pub fn accept(&self, id: u32, t: i64) -> Option<&Key> {
        self.accepted(t).find(|k| k.id == id)
    }
    pub fn accepted(&self, t: i64) -> impl Iterator<Item = &Key> {
        self.0.iter().filter(move |k| !k.secret.is_empty() && k.accept.contains(t))
    }
}

pub fn unix_time() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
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
