//! Packets that must be built by hand: echo packets, which are addressed to
//! ourselves but sent to the neighbor, and S-BFD packets in an SRv6 tunnel.

use etherparse::{
    IpDscp, IpHeaders, IpNumber, Ipv4Header, Ipv6Header, Ipv6RawExtHeader, LinkSlice, NetSlice, PacketBuilder,
    SlicedPacket, TransportSlice,
};
use proto_rt::wire::{Rd, Wr};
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

/// Headers with TTL 255, marked as network control (CS6).
fn headers(src: IpAddr, dst: IpAddr) -> IpHeaders {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let h = Ipv4Header {
                dscp: IpDscp::CS6,
                dont_fragment: false,
                time_to_live: 255,
                source: s.octets(),
                destination: d.octets(),
                ..Default::default()
            };
            IpHeaders::Ipv4(h, Default::default())
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => IpHeaders::Ipv6(ipv6(s, d), Default::default()),
        _ => unreachable!("addresses of different families"),
    }
}

fn ipv6(src: Ipv6Addr, dst: Ipv6Addr) -> Ipv6Header {
    Ipv6Header {
        traffic_class: 0xc0,
        hop_limit: 255,
        source: src.octets(),
        destination: dst.octets(),
        ..Default::default()
    }
}

const FITS: &str = "small, and written to memory";

/// From and to our own address, but sent to the neighbor's MAC address: its
/// forwarding plane returns it.
pub fn echo_frame(ours: Mac, neighbor: Mac, local: IpAddr, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(110);
    PacketBuilder::ethernet2(ours, neighbor)
        .ip(headers(local, local))
        .udp(ECHO_PORT, ECHO_PORT)
        .write(&mut b, payload)
        .expect(FITS);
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
    let p = SlicedPacket::from_ethernet(b).ok()?;
    let Some(LinkSlice::Ethernet2(eth)) = p.link else {
        return None;
    };
    let src = match p.net? {
        NetSlice::Ipv4(ip) => ip.header().source_addr().into(),
        NetSlice::Ipv6(ip) => ip.header().source_addr().into(),
        _ => return None,
    };
    let Some(TransportSlice::Udp(udp)) = p.transport else {
        return None;
    };
    Some(Frame {
        src_mac: eth.source(),
        src,
        dst_port: udp.destination_port(),
        data: udp.payload(),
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
    let mut inner = vec![];
    PacketBuilder::ip(headers(src.into(), dst.into()))
        .udp(sport, dport)
        .write(&mut inner, data)
        .expect(FITS);
    let more = &segs[1..];
    let mut b = vec![];
    let mut h = ipv6(outer, segs[0]);
    h.next_header = IpNumber::IPV6;
    let mut srh = vec![];
    if !more.is_empty() {
        // Type 4, segments left, last entry, flags, tag. The first segment is only in
        // the destination address.
        srh.p8(4).p8(more.len() as u8).p8(more.len() as u8 - 1).p8(0).p16(0);
        more.iter().rev().for_each(|s| srh.extend(s.octets()));
        let r = Ipv6RawExtHeader::new_raw(IpNumber::IPV6, &srh).expect("a multiple of eight, less two");
        h.next_header = IpNumber::IPV6_ROUTE_HEADER;
        srh = r.to_bytes().to_vec();
    }
    h.payload_length = (srh.len() + inner.len()) as u16;
    b.extend(h.to_bytes());
    b.extend(srh);
    b.extend(inner);
    (segs[0], b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo() {
        for a in ["192.0.2.1", "2001:db8::1"] {
            let a: IpAddr = a.parse().unwrap();
            let f = echo_frame([1; 6], [2; 6], a, &echo_payload(77, 5_000_001));
            let p = parse_frame(&f).unwrap();
            assert_eq!((p.src_mac, p.src, p.dst_port), ([1; 6], a, ECHO_PORT));
            assert_eq!(parse_echo(p.data), Some((77, 5_000_001)));
            if a.is_ipv4() {
                assert_eq!(proto_rt::wire::checksum(&[&f[14..34]]), 0);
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
