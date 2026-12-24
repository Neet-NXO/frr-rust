use std::net::{IpAddr, SocketAddr, SocketAddrV6};

const ROOM: usize = size_of::<libc::sockaddr_storage>();

/// An address in the form of the kernel, of any family.
#[derive(Clone, Copy)]
pub struct Addr {
    b: [u8; ROOM],
    len: usize,
}

/// An address of the link layer, for packet sockets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub protocol: u16,
    pub ifindex: u32,
    /// The first `len` bytes count.
    pub addr: [u8; 8],
    pub len: u8,
}

impl Default for Addr {
    fn default() -> Addr {
        Addr { b: [0; ROOM], len: 0 }
    }
}

impl Addr {
    /// Room for the kernel to fill in; then `set_len`.
    pub(crate) fn room(&mut self) -> &mut [u8] {
        &mut self.b
    }
    pub(crate) fn set_len(&mut self, len: usize) {
        self.len = len.min(ROOM);
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.b[..self.len]
    }
    /// `struct sockaddr_storage`: with zeros up to its full length.
    pub fn storage(&self) -> [u8; ROOM] {
        self.b
    }
    fn at<const N: usize>(&self, at: usize) -> [u8; N] {
        self.b[at..at + N].try_into().expect("within the storage")
    }
    fn set(&mut self, at: usize, v: &[u8]) {
        self.b[at..at + v.len()].copy_from_slice(v);
    }
    fn family(&self) -> i32 {
        if self.len < 2 { 0 } else { u16::from_ne_bytes(self.at(0)) as i32 }
    }

    pub fn to_socket(&self) -> Option<SocketAddr> {
        let port = u16::from_be_bytes(self.at(2));
        match self.family() {
            libc::AF_INET => Some(SocketAddr::new(IpAddr::from(self.at::<4>(4)), port)),
            libc::AF_INET6 => {
                Some(SocketAddrV6::new(self.at::<16>(8).into(), port, u32::from_be_bytes(self.at(4)), u32::from_ne_bytes(self.at(24))).into())
            }
            _ => None,
        }
    }

    pub fn to_link(&self) -> Option<Link> {
        (self.family() == libc::AF_PACKET).then(|| Link {
            protocol: u16::from_be_bytes(self.at(2)),
            ifindex: u32::from_ne_bytes(self.at(4)),
            len: self.b[11],
            addr: self.at(12),
        })
    }
}

impl From<SocketAddr> for Addr {
    fn from(s: SocketAddr) -> Addr {
        let mut a = Addr::default();
        a.set(2, &s.port().to_be_bytes());
        match s {
            SocketAddr::V4(s) => {
                a.set(0, &(libc::AF_INET as u16).to_ne_bytes());
                a.set(4, &s.ip().octets());
                a.len = size_of::<libc::sockaddr_in>();
            }
            SocketAddr::V6(s) => {
                a.set(0, &(libc::AF_INET6 as u16).to_ne_bytes());
                a.set(4, &s.flowinfo().to_be_bytes());
                a.set(8, &s.ip().octets());
                a.set(24, &s.scope_id().to_ne_bytes());
                a.len = size_of::<libc::sockaddr_in6>();
            }
        }
        a
    }
}

impl From<IpAddr> for Addr {
    fn from(a: IpAddr) -> Addr {
        SocketAddr::new(a, 0).into()
    }
}

impl From<Link> for Addr {
    fn from(l: Link) -> Addr {
        let mut a = Addr::default();
        a.set(0, &(libc::AF_PACKET as u16).to_ne_bytes());
        a.set(2, &l.protocol.to_be_bytes());
        a.set(4, &l.ifindex.to_ne_bytes());
        a.b[11] = l.len;
        a.set(12, &l.addr);
        a.len = size_of::<libc::sockaddr_ll>();
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn both_ways() {
        for s in ["192.0.2.1:179", "[2001:db8::1%7]:65535", "0.0.0.0:0"] {
            let s: SocketAddr = s.parse().unwrap();
            assert_eq!((Addr::from(s).to_socket(), Addr::from(s).to_link()), (Some(s), None));
        }
        let l = Link { protocol: 0x88cc, ifindex: 70000, addr: [1, 2, 3, 4, 5, 6, 0, 0], len: 6 };
        assert_eq!((Addr::from(l).to_link(), Addr::from(l).to_socket()), (Some(l), None));
        assert_eq!((Addr::default().to_socket(), Addr::default().to_link()), (None, None));
    }

    /// The places used above are those of the C library's structures.
    #[test]
    fn layout() {
        use libc::{sockaddr_in as v4, sockaddr_in6 as v6, sockaddr_ll as ll};
        assert_eq!((offset_of!(v4, sin_family), offset_of!(v4, sin_port), offset_of!(v4, sin_addr)), (0, 2, 4));
        assert_eq!((offset_of!(v6, sin6_port), offset_of!(v6, sin6_flowinfo), offset_of!(v6, sin6_addr), offset_of!(v6, sin6_scope_id)), (2, 4, 8, 24));
        assert_eq!((offset_of!(ll, sll_protocol), offset_of!(ll, sll_ifindex), offset_of!(ll, sll_halen), offset_of!(ll, sll_addr)), (2, 4, 11, 12));
    }
}
