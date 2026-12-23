//! The kernel's multicast forwarding: virtual interfaces, the forwarding cache,
//! and the packets it asks about.

use crate::engine::{vifs, Counters, VifSet, REG_VIF};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// Both families use the same numbers (linux/mroute.h, linux/mroute6.h).
const MRT_INIT: i32 = 200;
const MRT_DONE: i32 = 201;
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
const SIOCGETSGCNT: u64 = 0x89e1;
const ICMP6_FILTER: i32 = 1;

#[repr(C)]
struct VifCtl {
    vif: u16,
    flags: u8,
    threshold: u8,
    rate: u32,
    ifindex: i32,
    remote: u32,
}
#[repr(C)]
struct MifCtl {
    mif: u16,
    flags: u8,
    threshold: u8,
    ifindex: u16,
    rate: u32,
}
#[repr(C)]
struct MfcCtl {
    origin: u32,
    group: u32,
    parent: u16,
    ttls: [u8; 32],
    counters: [u32; 3],
    expire: i32,
}
#[repr(C)]
struct Mf6cCtl {
    origin: libc::sockaddr_in6,
    group: libc::sockaddr_in6,
    parent: u16,
    ifs: [u32; 8],
}
#[repr(C)]
struct SgReq {
    src: u32,
    group: u32,
    packets: libc::c_ulong,
    bytes: libc::c_ulong,
    wrong_if: libc::c_ulong,
}
#[repr(C)]
struct SgReq6 {
    src: libc::sockaddr_in6,
    group: libc::sockaddr_in6,
    packets: libc::c_ulong,
    bytes: libc::c_ulong,
    wrong_if: libc::c_ulong,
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
fn v6(a: IpAddr) -> libc::sockaddr_in6 {
    let IpAddr::V6(a) = a else { unreachable!("an IPv4 address in an IPv6 table") };
    let mut s: libc::sockaddr_in6 = unsafe { zeroed() };
    s.sin6_family = libc::AF_INET6 as _;
    s.sin6_addr.s6_addr = a.octets();
    s
}

/// The routing socket of one VRF and address family. The kernel gives it to one
/// program only and forgets everything when it is closed.
pub struct MRoute {
    fd: OwnedFd,
    v6: bool,
}

impl MRoute {
    /// `vrf`: name and routing table, unless it is the default VRF.
    pub fn open(is_v6: bool, vrf: Option<(&str, u32)>) -> io::Result<MRoute> {
        let (family, proto) = if is_v6 { (libc::AF_INET6, libc::IPPROTO_ICMPV6) } else { (libc::AF_INET, libc::IPPROTO_IGMP) };
        let fd = unsafe { libc::socket(family, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = MRoute { fd: unsafe { OwnedFd::from_raw_fd(fd) }, v6: is_v6 };
        if is_v6 {
            // MLD has a socket of its own. What the kernel tells us passes regardless.
            s.setopt(libc::IPPROTO_ICMPV6, ICMP6_FILTER, &[u32::MAX; 8])?;
        } else {
            s.setopt(libc::IPPROTO_IP, libc::IP_PKTINFO, &1i32)?;
            // Router Alert, as in all IGMP messages that we send.
            s.setopt(libc::IPPROTO_IP, libc::IP_OPTIONS, &[0x94u8, 4, 0, 0])?;
            s.setopt(libc::IPPROTO_IP, libc::IP_TOS, &0xc0i32)?;
            s.setopt(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &1i32)?;
            s.setopt(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0i32)?;
        }
        // Bursts of new sources.
        let size = 8 << 20;
        if s.setopt(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size).is_err() {
            let _ = s.setopt(libc::SOL_SOCKET, libc::SO_RCVBUF, &size);
        }
        if let Some((name, table)) = vrf {
            s.ctl(MRT_TABLE, &table)?;
            let n = name.as_bytes();
            let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, n.as_ptr() as *const _, n.len() as _) };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        s.ctl(MRT_INIT, &1i32).map_err(|e| match e.raw_os_error() {
            Some(libc::EADDRINUSE) => io::Error::new(e.kind(), "another multicast routing program is running"),
            Some(libc::ENOPROTOOPT) => io::Error::new(e.kind(), "the kernel has no multicast routing"),
            _ => e,
        })?;
        s.ctl(MRT_PIM, &1i32)?;
        Ok(s)
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    fn setopt<T>(&self, level: i32, name: i32, v: &T) -> io::Result<()> {
        let r = unsafe { libc::setsockopt(self.fd(), level, name, v as *const T as *const _, size_of::<T>() as _) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
    fn ctl<T>(&self, name: i32, v: &T) -> io::Result<()> {
        self.setopt(if self.v6 { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP }, name, v)
    }

    /// `ifindex` does not matter for the Register interface.
    pub fn add_vif(&self, vif: u8, ifindex: u32) -> io::Result<()> {
        let register = vif == REG_VIF;
        if self.v6 {
            let flags = if register { MIFF_REGISTER } else { 0 };
            self.ctl(MRT_ADD_VIF, &MifCtl { mif: vif as u16, flags, threshold: 1, ifindex: ifindex as u16, rate: 0 })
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
            let mut c = Mf6cCtl { origin: v6(source), group: v6(group), parent: iif as u16, ifs: [0; 8] };
            c.ifs[0] = oifs;
            self.ctl(op, &c)
        } else {
            let mut c = MfcCtl { origin: v4(source), group: v4(group), parent: iif as u16, ttls: [0; 32], counters: [0; 3], expire: 0 };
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
        let get = |p: *mut libc::c_void| unsafe { libc::ioctl(self.fd(), SIOCGETSGCNT as _, p) } == 0;
        let ok = |packets: libc::c_ulong, bytes: libc::c_ulong, wrong: libc::c_ulong| Some(Counters { packets, bytes, wrong_if: wrong });
        if self.v6 {
            let mut r = SgReq6 { src: v6(source), group: v6(group), packets: 0, bytes: 0, wrong_if: 0 };
            get(&mut r as *mut _ as *mut _).then_some(())?;
            ok(r.packets, r.bytes, r.wrong_if)
        } else {
            let mut r = SgReq { src: v4(source), group: v4(group), packets: 0, bytes: 0, wrong_if: 0 };
            get(&mut r as *mut _ as *mut _).then_some(())?;
            ok(r.packets, r.bytes, r.wrong_if)
        }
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

impl Drop for MRoute {
    fn drop(&mut self) {
        let _ = self.ctl(MRT_DONE, &1i32);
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
