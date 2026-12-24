//! The control packet (RFC 5880, 4.1) and its authentication section (4.2 - 4.4).

use serde::{Deserialize, Serialize};
use bfd_api::SessionState;
use proto_rt::auth;
use proto_rt::wire::{Malformed, Parse, Rd, Wr};

pub const POLL: u8 = 0x20;
pub const FINAL: u8 = 0x10;
pub const CPI: u8 = 0x08;
pub const AUTH: u8 = 0x04;
pub const DEMAND: u8 = 0x02;
pub const MULTIPOINT: u8 = 0x01;

/// Times are in microseconds, as on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub diag: u8,
    pub state: SessionState,
    pub flags: u8,
    pub mult: u8,
    pub my_discr: u32,
    pub your_discr: u32,
    pub min_tx: u32,
    pub min_rx: u32,
    pub min_echo_rx: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthType {
    Simple = 1,
    Md5 = 2,
    MeticulousMd5 = 3,
    Sha1 = 4,
    MeticulousSha1 = 5,
}

impl AuthType {
    pub fn meticulous(self) -> bool {
        matches!(self, AuthType::MeticulousMd5 | AuthType::MeticulousSha1)
    }
    pub fn name(self) -> &'static str {
        match self {
            AuthType::Simple => "cleartext",
            AuthType::Md5 | AuthType::MeticulousMd5 => "keyed-md5",
            AuthType::Sha1 | AuthType::MeticulousSha1 => "keyed-sha1",
        }
    }
}

/// How keyed digests are calculated.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Digest {
    /// HMAC over the packet with a digest of zeros. FRR does it this way.
    Hmac,
    /// Hash over the packet with the key in place of the digest, as RFC 5880 says.
    #[default]
    Rfc,
}

/// The authentication section of a received packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth<'a> {
    pub ty: u8,
    pub key_id: u8,
    /// Everything after the key id.
    body: &'a [u8],
}

impl Digest {
    pub fn other(self) -> Digest {
        match self {
            Digest::Hmac => Digest::Rfc,
            Digest::Rfc => Digest::Hmac,
        }
    }
}

impl Packet {
    /// Checks everything that RFC 5880, 6.8.6 demands before the session is known.
    pub fn parse(b: &[u8]) -> Parse<(Packet, Option<Auth<'_>>, &[u8])> {
        let mut r = Rd(b);
        let (vd, sf, mult, len) = (r.u8()?, r.u8()?, r.u8()?, r.u8()? as usize);
        let min = if sf & AUTH != 0 { 26 } else { 24 };
        let p = Packet {
            diag: vd & 31,
            state: [
                SessionState::AdminDown,
                SessionState::Down,
                SessionState::Init,
                SessionState::Up,
            ][(sf >> 6) as usize],
            flags: sf & 0x3f,
            mult,
            my_discr: r.u32()?,
            your_discr: r.u32()?,
            min_tx: r.u32()?,
            min_rx: r.u32()?,
            min_echo_rx: r.u32()?,
        };
        if vd >> 5 != 1
            || len < min
            || len > b.len()
            || mult == 0
            || sf & MULTIPOINT != 0
            || p.my_discr == 0
        {
            return Err(Malformed);
        }
        if p.your_discr == 0 && !matches!(p.state, SessionState::Down | SessionState::AdminDown) {
            return Err(Malformed);
        }
        let mut a = None;
        if sf & AUTH != 0 {
            let mut r = Rd(&b[24..len]);
            let (ty, alen) = (r.u8()?, r.u8()? as usize);
            // It fills the rest of the packet.
            if alen != len - 24 || alen < 3 {
                return Err(Malformed);
            }
            a = Some(Auth {
                ty,
                key_id: r.u8()?,
                body: r.rest(),
            });
        }
        Ok((p, a, &b[..len]))
    }

    pub fn write(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(52);
        b.p8(1 << 5 | self.diag)
            .p8((self.state as u8) << 6 | self.flags)
            .p8(self.mult)
            .p8(24);
        b.p32(self.my_discr)
            .p32(self.your_discr)
            .p32(self.min_tx)
            .p32(self.min_rx)
            .p32(self.min_echo_rx);
        b
    }

    /// Like `write`, with an authentication section.
    pub fn write_signed(
        mut self,
        ty: AuthType,
        key_id: u8,
        key: &str,
        seq: u32,
        how: Digest,
    ) -> Vec<u8> {
        self.flags |= AUTH;
        let mut b = self.write();
        b.p8(ty as u8);
        match ty {
            AuthType::Simple => {
                let k = &key.as_bytes()[..key.len().min(16)];
                b.p8(3 + k.len() as u8).p8(key_id).bytes(k);
            }
            AuthType::Md5 | AuthType::MeticulousMd5 => {
                b.p8(24).p8(key_id).p8(0).p32(seq);
            }
            AuthType::Sha1 | AuthType::MeticulousSha1 => {
                b.p8(28).p8(key_id).p8(0).p32(seq);
            }
        }
        b[3] = if ty == AuthType::Simple {
            b.len() as u8
        } else {
            24 + b[25]
        };
        if ty != AuthType::Simple {
            let d = digest(ty, &b, key, how);
            b.bytes(&d);
        }
        b
    }
}

/// `head`: the packet up to the digest.
fn digest(ty: AuthType, head: &[u8], key: &str, how: Digest) -> Vec<u8> {
    use proto_rt::cli::fixed;
    match (ty, how) {
        // FRR does not have this kind at all.
        (AuthType::Md5 | AuthType::MeticulousMd5, _) => {
            auth::md5(&[head, &fixed::<16>(key)]).to_vec()
        }
        (_, Digest::Rfc) => auth::sha1(&[head, &fixed::<20>(key)]).to_vec(),
        (_, Digest::Hmac) => auth::Algo::Sha1.mac(key.as_bytes(), &[head, &[0; 20]]),
    }
}

impl Auth<'_> {
    /// Does it prove knowledge of the key? `packet` is the whole packet. The
    /// sequence number is returned, 0 for simple passwords, and how the digest
    /// was calculated.
    pub fn verify(&self, ty: AuthType, packet: &[u8], key: &str) -> Option<(u32, Digest)> {
        if ty == AuthType::Simple {
            return auth::equal(self.body, &key.as_bytes()[..key.len().min(16)])
                .then_some((0, Digest::Hmac));
        }
        let n = if matches!(ty, AuthType::Md5 | AuthType::MeticulousMd5) {
            16
        } else {
            20
        };
        if self.body.len() != 5 + n {
            return None;
        }
        let seq = u32::from_be_bytes(self.body[1..5].try_into().unwrap());
        let good = |how: &Digest| {
            auth::equal(
                &digest(ty, &packet[..packet.len() - n], key, *how),
                &self.body[5..],
            )
        };
        [Digest::Rfc, Digest::Hmac]
            .into_iter()
            .find(good)
            .map(|how| (seq, how))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Packet = Packet {
        diag: 3,
        state: SessionState::Up,
        flags: POLL,
        mult: 3,
        my_discr: 7,
        your_discr: 9,
        min_tx: 300_000,
        min_rx: 1,
        min_echo_rx: 0,
    };

    #[test]
    fn round_trip() {
        let b = P.write();
        assert_eq!(b.len(), 24);
        assert_eq!(Packet::parse(&b), Ok((P, None, &b[..])));
        for (ty, how) in [
            (AuthType::Simple, Digest::Hmac),
            (AuthType::Md5, Digest::Rfc),
            (AuthType::MeticulousSha1, Digest::Hmac),
            (AuthType::Sha1, Digest::Rfc),
        ] {
            let b = P.write_signed(ty, 5, "secret", 77, how);
            assert_eq!(b[3] as usize, b.len());
            // Padding after the packet is not part of it.
            let mut padded = b.clone();
            padded.push(0);
            let (p, a, whole) = Packet::parse(&padded).unwrap();
            let a = a.unwrap();
            assert_eq!(
                (p.flags, a.ty, a.key_id, whole),
                (POLL | AUTH, ty as u8, 5, &b[..])
            );
            assert_eq!(
                a.verify(ty, whole, "secret"),
                Some((if ty == AuthType::Simple { 0 } else { 77 }, how))
            );
            assert_eq!(a.verify(ty, whole, "other!"), None);
        }
    }

    #[test]
    fn rejects() {
        let bad = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = P.write();
            f(&mut b);
            assert!(Packet::parse(&b).is_err());
        };
        bad(&|b| b[0] = 0x43); // version
        bad(&|b| b[2] = 0); // multiplier
        bad(&|b| b[3] = 25); // longer than the packet
        bad(&|b| b[3] = 23);
        bad(&|b| b[1] |= MULTIPOINT);
        bad(&|b| b[4..8].fill(0)); // no discriminator
        bad(&|b| b[8..12].fill(0)); // up without knowing us
        bad(&|b| b[1] |= AUTH);
        bad(&|b| b.truncate(23));
        // Never panics, whatever comes.
        let mut r = proto_rt::Rng::new(1);
        for _ in 0..100_000 {
            let mut b: Vec<u8> = (0..r.range(0, 60)).map(|_| r.u64() as u8).collect();
            if b.len() > 4 {
                b[0] = 0x20;
                b[3] = b.len() as u8;
            }
            if let Ok((_, Some(a), w)) = Packet::parse(&b) {
                a.verify(AuthType::Md5, w, "x");
                a.verify(AuthType::Sha1, w, "x");
            }
        }
    }
}
