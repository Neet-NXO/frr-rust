//! The kernel's multicast forwarding: virtual interfaces, the forwarding cache,
//! and the packets it asks about.

use crate::engine::{vifs, Counters, VifSet, REG_VIF};
use proto_rt::sock::{receive, setopt as set};
use proto_rt::Sock;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use sys::Addr;
use zerocopy::{Immutable, IntoBytes};

// Both families use the same numbers (linux/mroute.h, linux/mroute6.h).
const MRT_INIT: i32 = 200;
const MRT_ADD_VIF: i32 = 202;
const MRT_DEL_VIF: i32 = 203;
const MRT_ADD_MFC: i32 = 204;
const MRT_DEL_MFC: i32 = 205;
const MRT_PIM: i32 = 208;
const MRT_TABLE: i32 = 209;
/// For (*,G).
const MRT_ADD_MFC_PROXY: i32 = 210;
const MRT_DEL_MFC_PROXY: i32 = 211;
const VIFF_REGISTER: u8 = 4;
const VIFF_USE_IFINDEX: u8 = 8;
const MIFF_REGISTER: u8 = 1;
const ICMP6_FILTER: i32 = 1;

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct VifCtl {
    vif: u16,
    flags: u8,
    threshold: u8,
    rate: u32,
    ifindex: i32,
    remote: u32,
}
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct MifCtl {
    mif: u16,
    flags: u8,
    threshold: u8,
    ifindex: u16,
    pad: u16,
    rate: u32,
}
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct MfcCtl {
    origin: u32,
    group: u32,
    parent: u16,
    ttls: [u8; 32],
    pad: u16,
    counters: [u32; 3],
    expire: i32,
}
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Mf6cCtl {
    origin: [u8; 28],
    group: [u8; 28],
    parent: u16,
    pad: u16,
    ifs: [u32; 8],
}
/// What the kernel tells or asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upcall<'a> {
    NoCache { vif: u8, source: IpAddr, group: IpAddr },
    WrongVif { vif: u8, source: IpAddr, group: IpAddr },
    /// A packet sent to the Register interface, with its IP header.
    Whole(&'a [u8]),
    /// Not from the kernel: an IGMP packet.
    Packet,
}

fn v4(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(a) => u32::from(a).to_be(),
        _ => 0,
    }
}
/// `struct sockaddr_in6`
fn v6(a: IpAddr) -> [u8; 28] {
    assert!(a.is_ipv6(), "an IPv4 address in an IPv6 table");
    Addr::from(a).as_bytes().try_into().expect("an IPv6 address")
}

/// About a packet from [`recv`].
#[derive(Clone, Copy, Debug)]
pub struct Meta {
    pub len: usize,
    pub src: IpAddr,
    pub ifindex: u32,
    pub dst: Option<IpAddr>,
    /// The packet has a Router Alert option. Known for IPv6 only.
    pub router_alert: bool,
}

/// Room for bursts of new sources, and of Joins or reports. Used only while there is one.
pub fn receive_buffer(fd: RawFd) {
    let size = 8 << 20;
    if set(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size).is_err() {
        let _ = set(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &size);
    }
}

/// Is there a Router Alert (RFC 2711) among these hop-by-hop options?
fn has_router_alert(o: &[u8]) -> bool {
    let mut at = 2;
    while at < o.len() {
        match o[at] {
            0 => at += 1,
            5 => return true,
            _ => at += 2 + o.get(at + 1).map_or(o.len(), |n| *n as usize),
        }
    }
    false
}

/// Receive a packet with what the kernel knows about it. `None`: nothing there.
pub fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<Meta>> {
    let mut router_alert = false;
    let m = receive(fd, buf, |level, ty, d| {
        router_alert |= (level, ty) == (libc::IPPROTO_IPV6, libc::IPV6_HOPOPTS) && has_router_alert(d);
    })?;
    Ok(m.map(|m| Meta { len: m.len, src: m.src.ip(), ifindex: m.ifindex, dst: m.dst, router_alert }))
}

/// Make a raw ICMPv6 socket one for MLD: only its messages, and with Router Alert.
pub fn prepare_mld(fd: RawFd) -> io::Result<()> {
    let mut block = [u32::MAX; 8];
    for t in [130, 131, 132, 143] {
        block[t / 32] &= !(1 << (t % 32));
    }
    set(&fd, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &block)?;
    set(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPOPTS, &1i32)?;
    // Router Alert with value 0, MLD, and padding.
    set(&fd, libc::IPPROTO_IPV6, libc::IPV6_HOPOPTS, &[0u8, 0, 5, 2, 0, 0, 1, 0])
}

/// Join a group, from one source or from all, for as long as the socket is open.
pub fn join(fd: RawFd, ifindex: u32, group: IpAddr, source: Option<IpAddr>) -> io::Result<()> {
    const MCAST_JOIN_GROUP: i32 = 42;
    const MCAST_JOIN_SOURCE_GROUP: i32 = 46;
    /// struct group_source_req; without the source also struct group_req
    #[derive(IntoBytes, Immutable)]
    #[repr(C)]
    struct Req {
        ifindex: u32,
        // The addresses are aligned like a `long`.
        pad: [u8; size_of::<usize>() - 4],
        group: [u8; 128],
        source: [u8; 128],
    }
    let level = if group.is_ipv6() { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP };
    let r = Req { ifindex, pad: Default::default(), group: Addr::from(group).storage(), source: Addr::from(source.unwrap_or(group)).storage() };
    let b = r.as_bytes();
    match source {
        Some(_) => set(&fd, level, MCAST_JOIN_SOURCE_GROUP, b),
        None => set(&fd, level, MCAST_JOIN_GROUP, &b[..b.len() - 128]),
    }
}

/// The routing socket of one VRF and address family. The kernel gives it to one
/// program only and forgets everything when it is closed. The next process can have a copy:
/// then that is when both have closed theirs.
pub struct MRoute {
    sock: Sock,
    v6: bool,
}

impl MRoute {
    /// `vrf`: name and routing table, unless it is the default VRF.
    pub fn open(is_v6: bool, vrf: Option<(&str, u32)>) -> io::Result<MRoute> {
        let mut sock = Sock::raw(is_v6, if is_v6 { libc::IPPROTO_ICMPV6 } else { libc::IPPROTO_IGMP } as u8)?;
        if let Some((name, table)) = vrf {
            set(&sock.fd(), if is_v6 { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP }, MRT_TABLE, &table)?;
            sock = sock.device(name)?;
        }
        let s = MRoute { sock, v6: is_v6 };
        if is_v6 {
            // MLD has a socket of its own. What the kernel tells us passes regardless.
            s.setopt(libc::IPPROTO_ICMPV6, ICMP6_FILTER, &[u32::MAX; 8])?;
        } else {
            // Router Alert, as in all IGMP messages that we send. This system hears them too: its
            // kernel has to answer our queries for the groups that it has joined.
            s.setopt(libc::IPPROTO_IP, libc::IP_OPTIONS, &[0x94u8, 4, 0, 0])?;
            s.setopt(libc::IPPROTO_IP, libc::IP_TOS, &0xc0i32)?;
            s.setopt(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &1i32)?;
        }
        receive_buffer(s.fd());
        s.ctl(MRT_INIT, &1i32).map_err(|e| match e.raw_os_error() {
            Some(libc::EADDRINUSE) => io::Error::new(e.kind(), "another multicast routing program is running"),
            Some(libc::ENOPROTOOPT) => io::Error::new(e.kind(), "the kernel has no multicast routing"),
            _ => e,
        })?;
        s.ctl(MRT_PIM, &1i32)?;
        Ok(s)
    }

    /// One that another process has opened.
    pub fn adopt(sock: Sock) -> io::Result<MRoute> {
        let m = MRoute { v6: sock.is_ipv6(), sock };
        m.vif_count(REG_VIF).map(|_| m).ok_or_else(|| io::Error::other("the kernel does not take the socket for one of multicast routing"))
    }

    pub fn fd(&self) -> RawFd {
        self.sock.fd()
    }
    /// IPv4: for IGMP messages. They get a Router Alert option.
    pub fn sock(&self) -> &Sock {
        &self.sock
    }
    fn setopt<T: IntoBytes + Immutable>(&self, level: i32, name: i32, v: &T) -> io::Result<()> {
        set(&self.fd(), level, name, v)
    }
    fn ctl<T: IntoBytes + Immutable>(&self, name: i32, v: &T) -> io::Result<()> {
        self.setopt(if self.v6 { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP }, name, v)
    }

    /// `ifindex` does not matter for the Register interface.
    pub fn add_vif(&self, vif: u8, ifindex: u32) -> io::Result<()> {
        let register = vif == REG_VIF;
        if self.v6 {
            let flags = if register { MIFF_REGISTER } else { 0 };
            self.ctl(MRT_ADD_VIF, &MifCtl { mif: vif as u16, flags, threshold: 1, ifindex: ifindex as u16, pad: 0, rate: 0 })
        } else {
            let flags = if register { VIFF_REGISTER } else { VIFF_USE_IFINDEX };
            self.ctl(MRT_ADD_VIF, &VifCtl { vif: vif as u16, flags, threshold: 1, rate: 0, ifindex: ifindex as i32, remote: 0 })
        }
    }
    pub fn del_vif(&self, vif: u8) -> io::Result<()> {
        if self.v6 {
            self.ctl(MRT_DEL_VIF, &(vif as i32))
        } else {
            self.ctl(MRT_DEL_VIF, &VifCtl { vif: vif as u16, flags: 0, threshold: 0, rate: 0, ifindex: 0, remote: 0 })
        }
    }

    fn mfc(&self, op: i32, source: IpAddr, group: IpAddr, iif: u8, oifs: VifSet) -> io::Result<()> {
        if self.v6 {
            let mut c = Mf6cCtl { origin: v6(source), group: v6(group), parent: iif as u16, pad: 0, ifs: [0; 8] };
            c.ifs[0] = oifs;
            self.ctl(op, &c)
        } else {
            let mut c = MfcCtl { origin: v4(source), group: v4(group), parent: iif as u16, ttls: [0; 32], pad: 0, counters: [0; 3], expire: 0 };
            vifs(oifs).for_each(|v| c.ttls[v as usize] = 1);
            self.ctl(op, &c)
        }
    }
    /// `source` is unspecified for (*,G); then `iif` must be in `oifs`.
    pub fn set(&self, source: IpAddr, group: IpAddr, iif: u8, oifs: VifSet) -> io::Result<()> {
        self.mfc(if source.is_unspecified() { MRT_ADD_MFC_PROXY } else { MRT_ADD_MFC }, source, group, iif, oifs)
    }
    pub fn del(&self, source: IpAddr, group: IpAddr, iif: u8) -> io::Result<()> {
        self.mfc(if source.is_unspecified() { MRT_DEL_MFC_PROXY } else { MRT_DEL_MFC }, source, group, iif, 0)
    }

    pub fn count(&self, source: IpAddr, group: IpAddr) -> Option<Counters> {
        let what = if self.v6 {
            let mut a = [0; 56];
            a[..28].copy_from_slice(&v6(source));
            a[28..].copy_from_slice(&v6(group));
            sys::Counters::Entry6(a)
        } else {
            let mut a = [0; 8];
            a[..4].copy_from_slice(v4(source).as_bytes());
            a[4..].copy_from_slice(v4(group).as_bytes());
            sys::Counters::Entry4(a)
        };
        let [packets, bytes, wrong_if, _] = sys::multicast_counters(&self.fd(), what).ok()?;
        Some(Counters { packets, bytes, wrong_if })
    }

    /// Packets in and out, bytes in and out of an interface.
    pub fn vif_count(&self, vif: u8) -> Option<[u64; 4]> {
        sys::multicast_counters(&self.fd(), sys::Counters::Interface(vif as u16)).ok()
    }

    /// Tell upcalls from IGMP packets, which come through the same socket.
    pub fn upcall(is_v6: bool, b: &[u8]) -> Option<Upcall<'_>> {
        let (kind, vif, source, group, rest): (u8, u8, IpAddr, IpAddr, &[u8]);
        if is_v6 {
            // struct mrt6msg
            if b.len() < 40 || b[0] != 0 {
                return None;
            }
            let addr = |n: usize| IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&b[n..n + 16]).expect("16 bytes")));
            (kind, vif, source, group, rest) = (b[1], b[2], addr(8), addr(24), &b[40..]);
        } else {
            // struct igmpmsg looks like an IP header with protocol 0.
            if b.len() < 20 {
                return None;
            }
            if b[9] != 0 {
                return Some(Upcall::Packet);
            }
            let addr = |n: usize| IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&b[n..n + 4]).expect("4 bytes")));
            (kind, vif, source, group, rest) = (b[8], b[10], addr(12), addr(16), &b[20..]);
        }
        Some(match kind {
            1 => Upcall::NoCache { vif, source, group },
            2 => Upcall::WrongVif { vif, source, group },
            3 => Upcall::Whole(rest),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts() {
        assert_eq!((size_of::<VifCtl>(), size_of::<MifCtl>(), size_of::<MfcCtl>(), size_of::<Mf6cCtl>()), (16, 12, 60, 92));
    }

    #[test]
    fn router_alert() {
        assert!(has_router_alert(&[58, 0, 5, 2, 0, 0, 1, 0]) && has_router_alert(&[58, 0, 0, 0, 5, 2, 0, 0]));
        assert!(!has_router_alert(&[58, 0, 1, 4, 0, 0, 0, 0]) && !has_router_alert(&[58, 0, 1]));
    }

    #[test]
    fn upcalls() {
        let mut b = vec![0u8; 20];
        (b[8], b[10]) = (1, 5);
        b[12..16].copy_from_slice(&[10, 0, 0, 1]);
        b[16..20].copy_from_slice(&[239, 1, 1, 1]);
        let (source, group) = ("10.0.0.1".parse().unwrap(), "239.1.1.1".parse().unwrap());
        assert_eq!(MRoute::upcall(false, &b), Some(Upcall::NoCache { vif: 5, source, group }));
        b[9] = 2;
        assert_eq!(MRoute::upcall(false, &b), Some(Upcall::Packet));
        let mut b = vec![0u8; 41];
        (b[1], b[2], b[8], b[24]) = (3, 0, 0x20, 0xff);
        assert_eq!(MRoute::upcall(true, &b), Some(Upcall::Whole(&[0])));
    }
}
