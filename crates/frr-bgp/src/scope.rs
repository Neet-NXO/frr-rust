//! Link-local addresses with their interface.
//!
//! The same link-local address can exist on every interface, so inside this
//! crate the interface index is kept in octets 4 to 7, which are zero on the
//! wire. Addresses are `bare` again before they leave the crate.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

pub fn is_link_local(a: IpAddr) -> bool {
    matches!(a, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

/// Bind a link-local address to an interface; others stay as they are.
pub fn with(a: IpAddr, ifindex: u32) -> IpAddr {
    match a {
        IpAddr::V6(v) if is_link_local(a) => {
            let mut o = v.octets();
            o[4..8].copy_from_slice(&ifindex.to_be_bytes());
            Ipv6Addr::from(o).into()
        }
        _ => a,
    }
}

/// The interface index of a link-local address, or 0.
pub fn of(a: IpAddr) -> u32 {
    match a {
        IpAddr::V6(v) if is_link_local(a) => u32::from_be_bytes(v.octets()[4..8].try_into().unwrap()),
        _ => 0,
    }
}

pub fn bare(a: IpAddr) -> IpAddr {
    with(a, 0)
}

pub fn to_socket(a: IpAddr, port: u16) -> SocketAddr {
    match bare(a) {
        IpAddr::V6(v) => SocketAddrV6::new(v, port, 0, of(a)).into(),
        v => SocketAddr::new(v, port),
    }
}

pub fn from_socket(a: SocketAddr) -> IpAddr {
    match a {
        SocketAddr::V6(v) => with(a.ip(), v.scope_id()),
        _ => a.ip(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let a: IpAddr = "fe80::1".parse().unwrap();
        let s = with(a, 70000);
        assert_eq!((of(s), bare(s), of(a)), (70000, a, 0));
        assert_eq!(from_socket(to_socket(s, 179)), s);
        for a in ["2001:db8::1", "10.0.0.1"] {
            let a: IpAddr = a.parse().unwrap();
            assert_eq!((with(a, 5), of(a), from_socket(to_socket(a, 1))), (a, 0, a));
        }
    }
}
