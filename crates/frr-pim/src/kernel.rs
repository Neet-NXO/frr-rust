//! The kernel's multicast forwarding: virtual interfaces, the forwarding cache,
//! and the packets it asks about.

use crate::engine::{vifs, Counters, VifSet, REG_VIF};
use proto_rt::Sock;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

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
/// The same numbers for IPv6.
const SIOCGETVIFCNT: u64 = 0x89e0;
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

fn set<T>(fd: RawFd, level: i32, name: i32, v: &T) -> io::Result<()> {
    let r = unsafe { libc::setsockopt(fd, level, name, v as *const T as *const _, size_of::<T>() as _) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Room for bursts of new sources, and of Joins or reports. Used only while there is one.
pub fn receive_buffer(fd: RawFd) {
    let size = 8 << 20;
    if set(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size).is_err() {
        let _ = set(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &size);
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
    unsafe {
        let mut from: libc::sockaddr_storage = zeroed();
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
        let mut ctl = [0u64; 64];
        let mut m: libc::msghdr = zeroed();
        m.msg_name = &mut from as *mut _ as *mut _;
        m.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = ctl.as_mut_ptr() as *mut _;
        m.msg_controllen = size_of_val(&ctl) as _;
        let n = libc::recvmsg(fd, &mut m, 0);
        if n < 0 {
            let e = io::Error::last_os_error();
            return if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) { Ok(None) } else { Err(e) };
        }
        let src = if from.ss_family as i32 == libc::AF_INET6 {
            IpAddr::from(Ipv6Addr::from((*(&from as *const _ as *const libc::sockaddr_in6)).sin6_addr.s6_addr))
        } else {
            IpAddr::from(Ipv4Addr::from(u32::from_be((*(&from as *const _ as *const libc::sockaddr_in)).sin_addr.s_addr)))
        };
        let mut r = Meta { len: n as usize, src, ifindex: 0, dst: None, router_alert: false };
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            let d = libc::CMSG_DATA(c);
            match ((*c).cmsg_level, (*c).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let i = std::ptr::read_unaligned(d as *const libc::in_pktinfo);
                    r.ifindex = i.ipi_ifindex as u32;
                    r.dst = Some(Ipv4Addr::from(u32::from_be(i.ipi_addr.s_addr)).into());
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let i = std::ptr::read_unaligned(d as *const libc::in6_pktinfo);
                    r.ifindex = i.ipi6_ifindex as u32;
                    r.dst = Some(Ipv6Addr::from(i.ipi6_addr.s6_addr).into());
                }
                (libc::IPPROTO_IPV6, libc::IPV6_HOPOPTS) => {
                    let len = (*c).cmsg_len as usize - (d as usize - c as usize);
                    r.router_alert = has_router_alert(std::slice::from_raw_parts(d, len));
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
        Ok(Some(r))
    }
}

/// Make a raw ICMPv6 socket one for MLD: only its messages, and with Router Alert.
pub fn prepare_mld(fd: RawFd) -> io::Result<()> {
    let mut block = [u32::MAX; 8];
    for t in [130, 131, 132, 143] {
        block[t / 32] &= !(1 << (t % 32));
    }
    set(fd, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &block)?;
    set(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPOPTS, &1i32)?;
    // Router Alert with value 0, MLD, and padding.
    set(fd, libc::IPPROTO_IPV6, libc::IPV6_HOPOPTS, &[0u8, 0, 5, 2, 0, 0, 1, 0])
}

/// Join a group, from one source or from all, for as long as the socket is open.
pub fn join(fd: RawFd, ifindex: u32, group: IpAddr, source: Option<IpAddr>) -> io::Result<()> {
    const MCAST_JOIN_GROUP: i32 = 42;
    const MCAST_JOIN_SOURCE_GROUP: i32 = 46;
    #[repr(C)]
    struct Req {
        ifindex: u32,
        group: libc::sockaddr_storage,
        source: libc::sockaddr_storage,
    }
    let to = |a: IpAddr| unsafe {
        let mut s: libc::sockaddr_storage = zeroed();
        match a {
            IpAddr::V4(_) => {
                let p = &mut s as *mut _ as *mut libc::sockaddr_in;
                (*p).sin_family = libc::AF_INET as _;
                (*p).sin_addr.s_addr = v4(a);
            }
            IpAddr::V6(_) => *(&mut s as *mut _ as *mut libc::sockaddr_in6) = v6(a),
        }
        s
    };
    let level = if group.is_ipv6() { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP };
    let r = Req { ifindex, group: to(group), source: to(source.unwrap_or(group)) };
    let (name, len) = match source {
        Some(_) => (MCAST_JOIN_SOURCE_GROUP, size_of::<Req>()),
        None => (MCAST_JOIN_GROUP, size_of::<Req>() - size_of::<libc::sockaddr_storage>()),
    };
    let e = unsafe { libc::setsockopt(fd, level, name, &r as *const _ as *const _, len as _) };
    if e < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The routing socket of one VRF and address family. The kernel gives it to one
/// program only and forgets everything when it is closed.
pub struct MRoute {
    sock: Sock,
    v6: bool,
}

impl MRoute {
    /// `vrf`: name and routing table, unless it is the default VRF.
    pub fn open(is_v6: bool, vrf: Option<(&str, u32)>) -> io::Result<MRoute> {
        let mut sock = Sock::raw(is_v6, if is_v6 { libc::IPPROTO_ICMPV6 } else { libc::IPPROTO_IGMP } as u8)?;
        if let Some((name, table)) = vrf {
            set(sock.fd(), if is_v6 { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP }, MRT_TABLE, &table)?;
            sock = sock.device(name)?;
        }
        let s = MRoute { sock, v6: is_v6 };
        if is_v6 {
            // MLD has a socket of its own. What the kernel tells us passes regardless.
            s.setopt(libc::IPPROTO_ICMPV6, ICMP6_FILTER, &[u32::MAX; 8])?;
        } else {
            // Router Alert, as in all IGMP messages that we send.
            s.setopt(libc::IPPROTO_IP, libc::IP_OPTIONS, &[0x94u8, 4, 0, 0])?;
            s.setopt(libc::IPPROTO_IP, libc::IP_TOS, &0xc0i32)?;
            s.setopt(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &1i32)?;
            s.setopt(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0i32)?;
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

    pub fn fd(&self) -> RawFd {
        self.sock.fd()
    }
    /// IPv4: for IGMP messages. They get a Router Alert option.
    pub fn sock(&self) -> &Sock {
        &self.sock
    }
    fn setopt<T>(&self, level: i32, name: i32, v: &T) -> io::Result<()> {
        set(self.fd(), level, name, v)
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

    /// Packets in and out, bytes in and out of an interface.
    pub fn vif_count(&self, vif: u8) -> Option<[u64; 4]> {
        // struct sioc_vif_req and sioc_mif_req6 are alike.
        #[repr(C)]
        struct Req {
            vif: u16,
            n: [libc::c_ulong; 4],
        }
        let mut r = Req { vif: vif as u16, n: [0; 4] };
        let ok = unsafe { libc::ioctl(self.fd(), SIOCGETVIFCNT as _, &mut r as *mut Req) } == 0;
        #[allow(clippy::useless_conversion)]
        ok.then(|| r.n.map(u64::from))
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
