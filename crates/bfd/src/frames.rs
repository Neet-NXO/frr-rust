//! Packets that must be built by hand: echo packets, which are addressed to
//! ourselves but sent to the neighbor, and S-BFD packets in an SRv6 tunnel.

use proto_rt::wire::{checksum, pseudo4, pseudo6, Rd, Wr};
use rib_api::Mac;
use std::net::{IpAddr, Ipv6Addr};

pub const ECHO_PORT: u16 = 3785;
/// Length of our echo payload: version, length, reserved, discriminator, two
/// times. The original FRR uses the same.
pub const ECHO_LEN: usize = 24;

pub fn echo_payload(discr: u32, us: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(ECHO_LEN);
    b.p8(1)
        .p8(ECHO_LEN as u8)
        .p16(0)
        .p32(discr)
        .p64(us / 1_000_000)
        .p64(us % 1_000_000);
    b
}

/// Discriminator and sending time in microseconds.
pub fn parse_echo(b: &[u8]) -> Option<(u32, u64)> {
    let mut r = Rd(b);
    if r.u8().ok()? != 1 || r.u8().ok()? as usize != ECHO_LEN || b.len() < ECHO_LEN {
        return None;
    }
    r.u16().ok()?;
    let d = r.u32().ok()?;
    Some((
        d,
        r.u64()
            .ok()?
            .checked_mul(1_000_000)?
            .checked_add(r.u64().ok()?)?,
    ))
}

/// An IP packet with a UDP datagram, TTL 255, marked as network control.
fn ip_udp(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let ulen = 8 + data.len() as u16;
    let mut udp = Vec::with_capacity(ulen as usize);
    udp.p16(sport).p16(dport).p16(ulen).p16(0).bytes(data);
    let mut b = Vec::with_capacity(40 + udp.len());
    let sum = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            b.p8(0x45)
                .p8(0xc0)
                .p16(20 + ulen)
                .p32(0)
                .p8(255)
                .p8(17)
                .p16(0)
                .addr(src)
                .addr(dst);
            let c = checksum(&[&b]);
            b.set16(10, c);
            checksum(&[&pseudo4(s, d, ulen, 17), &udp])
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            b.p32(6 << 28 | 0xc0 << 20)
                .p16(ulen)
                .p8(17)
                .p8(255)
                .addr(src)
                .addr(dst);
            checksum(&[&pseudo6(s, d, ulen as u32, 17), &udp])
        }
        _ => unreachable!("addresses of different families"),
    };
    udp.set16(6, if sum == 0 { 0xffff } else { sum });
    b.bytes(&udp);
    b
}

/// From and to our own address, but sent to the neighbor's MAC address: its
/// forwarding plane returns it.
pub fn echo_frame(ours: &[u8], neighbor: Mac, local: IpAddr, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(110);
    b.bytes(&neighbor)
        .bytes(ours)
        .p16(if local.is_ipv4() { 0x0800 } else { 0x86dd });
    b.bytes(&ip_udp(local, local, ECHO_PORT, ECHO_PORT, payload));
    b
}

pub struct Frame<'a> {
    pub src_mac: Mac,
    pub src: IpAddr,
    pub dst_port: u16,
    pub data: &'a [u8],
}

/// Take apart what a packet socket with `only_udp_ports` delivers.
pub fn parse_frame(b: &[u8]) -> Option<Frame<'_>> {
    let mut r = Rd(b);
    r.take(6).ok()?;
    let src_mac = r.array().ok()?;
    let src: IpAddr = match r.u16().ok()? {
        0x0800 => {
            let (h, rest) = proto_rt::sock::strip_ipv4(r.0)?;
            r = Rd(rest);
            <[u8; 4]>::try_from(&h[12..16]).ok()?.into()
        }
        0x86dd => <[u8; 16]>::try_from(&r.take(40).ok()?[8..24]).ok()?.into(),
        _ => return None,
    };
    r.u16().ok()?;
    let dst_port = r.u16().ok()?;
    let len = r.u16().ok()?.checked_sub(8)? as usize;
    r.u16().ok()?;
    Some(Frame {
        src_mac,
        src,
        dst_port,
        data: r.take(len).ok()?,
    })
}

/// An S-BFD packet inside an SRv6 tunnel (H.Encaps.Red of RFC 8986, 5.2).
/// Returns the outer destination as well.
pub fn srv6_packet(
    outer: Ipv6Addr,
    segs: &[Ipv6Addr],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    data: &[u8],
) -> (Ipv6Addr, Vec<u8>) {
    let inner = ip_udp(src.into(), dst.into(), sport, dport, data);
    let more = &segs[1..];
    let srh = if more.is_empty() {
        0
    } else {
        8 + 16 * more.len()
    };
    let mut b = Vec::with_capacity(40 + srh + inner.len());
    b.p32(6 << 28 | 0xc0 << 20)
        .p16((srh + inner.len()) as u16)
        .p8(if srh > 0 { 43 } else { 41 })
        .p8(255);
    b.addr(outer.into()).addr(segs[0].into());
    if srh > 0 {
        // Type 4. The first segment is only in the destination address.
        b.p8(41)
            .p8(2 * more.len() as u8)
            .p8(4)
            .p8(more.len() as u8)
            .p8(more.len() as u8 - 1)
            .p8(0)
            .p16(0);
        for s in more.iter().rev() {
            b.addr((*s).into());
        }
    }
    b.bytes(&inner);
    (segs[0], b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo() {
        for a in ["192.0.2.1", "2001:db8::1"] {
            let a: IpAddr = a.parse().unwrap();
            let f = echo_frame(&[1; 6], [2; 6], a, &echo_payload(77, 5_000_001));
            let p = parse_frame(&f).unwrap();
            assert_eq!((p.src_mac, p.src, p.dst_port), ([1; 6], a, ECHO_PORT));
            assert_eq!(parse_echo(p.data), Some((77, 5_000_001)));
            if a.is_ipv4() {
                assert_eq!(checksum(&[&f[14..34]]), 0);
            }
            (0..f.len()).for_each(|n| assert!(parse_frame(&f[..n]).is_none()));
        }
    }

    #[test]
    fn tunnel() {
        let a = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        let (to, p) = srv6_packet(
            a("200::a"),
            &[a("100::b"), a("100::c"), a("100::d")],
            a("200::a"),
            a("200::d"),
            50000,
            7784,
            &[9; 24],
        );
        assert_eq!(to, a("100::b"));
        assert_eq!(
            (p[6], p[40], p[41], p[42], p[43], p[44]),
            (43, 41, 4, 4, 2, 1)
        );
        // Last segment first.
        assert_eq!(p[48..64], a("100::d").octets());
        assert_eq!(p.len(), 40 + 40 + 40 + 8 + 24);
    }
}
