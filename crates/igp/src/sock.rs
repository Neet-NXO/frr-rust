//! Raw sockets, one for each interface. Being bound to the interface also puts
//! them into its VRF.

use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn opt<T>(fd: RawFd, level: i32, name: i32, v: &T) -> io::Result<()> {
    check(unsafe { libc::setsockopt(fd, level, name, (v as *const T).cast(), size_of::<T>() as u32) }).map(drop)
}

fn bind_device(fd: RawFd, name: &str) -> io::Result<()> {
    let n = CString::new(name)?;
    let len = n.as_bytes_with_nul().len() as u32;
    check(unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, n.as_ptr().cast(), len) }).map(drop)
}

/// A packet that arrived.
#[derive(Clone, Copy, Debug)]
pub struct Meta {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
}

const OSPF: i32 = 89;

/// A socket for IP protocol 89.
pub struct OspfSocket {
    fd: RawFd,
    ifindex: u32,
    v6: bool,
}

impl Drop for OspfSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl OspfSocket {
    pub fn open(v6: bool, name: &str, ifindex: u32) -> io::Result<OspfSocket> {
        let af = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = check(unsafe { libc::socket(af, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, OSPF) })?;
        let s = OspfSocket { fd, ifindex, v6 };
        bind_device(fd, name)?;
        // Room for a burst of updates; without privilege the default stays.
        let _ = opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(8 << 20));
        let _ = opt(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &(4 << 20));
        let _ = opt(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, &6i32);
        if v6 {
            opt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &1i32)?;
            opt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &1i32)?;
            opt(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &1i32)?;
            opt(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, &0i32)?;
            opt(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &(ifindex as i32))?;
            opt(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &0xc0i32)?;
            opt(fd, libc::IPPROTO_RAW, 7 /* IPV6_CHECKSUM */, &12i32)
                .or_else(|_| opt(fd, libc::IPPROTO_IPV6, 7, &12i32))?;
        } else {
            opt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &1i32)?;
            opt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0i32)?;
            opt(fd, libc::IPPROTO_IP, libc::IP_TOS, &0xc0i32)?;
            opt(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_DONT)?;
            opt(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, &1i32)?;
        }
        Ok(s)
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Join or leave a multicast group.
    pub fn member(&self, group: IpAddr, on: bool) -> io::Result<()> {
        let r = match group {
            IpAddr::V4(g) => {
                let m = libc::ip_mreqn {
                    imr_multiaddr: libc::in_addr { s_addr: u32::from(g).to_be() },
                    imr_address: libc::in_addr { s_addr: 0 },
                    imr_ifindex: self.ifindex as i32,
                };
                opt(self.fd, libc::IPPROTO_IP, if on { libc::IP_ADD_MEMBERSHIP } else { libc::IP_DROP_MEMBERSHIP }, &m)
            }
            IpAddr::V6(g) => {
                let m = libc::ipv6_mreq {
                    ipv6mr_multiaddr: libc::in6_addr { s6_addr: g.octets() },
                    ipv6mr_interface: self.ifindex,
                };
                opt(self.fd, libc::IPPROTO_IPV6, if on { libc::IPV6_ADD_MEMBERSHIP } else { libc::IPV6_DROP_MEMBERSHIP }, &m)
            }
        };
        match r {
            Err(e) if on && e.raw_os_error() == Some(libc::EADDRINUSE) => Ok(()),
            Err(e) if !on && e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(()),
            r => r,
        }
    }

    pub fn send(&self, src: Option<IpAddr>, dst: IpAddr, pkt: &[u8]) -> io::Result<()> {
        unsafe {
            let mut iov = libc::iovec { iov_base: pkt.as_ptr() as *mut _, iov_len: pkt.len() };
            let mut cbuf = [0u64; 8];
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            let mut a4: libc::sockaddr_in = zeroed();
            let mut a6: libc::sockaddr_in6 = zeroed();
            match dst {
                IpAddr::V4(d) => {
                    a4.sin_family = libc::AF_INET as _;
                    a4.sin_addr.s_addr = u32::from(d).to_be();
                    msg.msg_name = (&mut a4 as *mut libc::sockaddr_in).cast();
                    msg.msg_namelen = size_of::<libc::sockaddr_in>() as u32;
                    let mut pi: libc::in_pktinfo = zeroed();
                    pi.ipi_ifindex = self.ifindex as i32;
                    if let Some(IpAddr::V4(s)) = src {
                        pi.ipi_spec_dst.s_addr = u32::from(s).to_be();
                    }
                    control(&mut msg, libc::IPPROTO_IP, libc::IP_PKTINFO, &pi);
                }
                IpAddr::V6(d) => {
                    a6.sin6_family = libc::AF_INET6 as _;
                    a6.sin6_addr.s6_addr = d.octets();
                    if d.is_unicast_link_local() || d.is_multicast() {
                        a6.sin6_scope_id = self.ifindex;
                    }
                    msg.msg_name = (&mut a6 as *mut libc::sockaddr_in6).cast();
                    msg.msg_namelen = size_of::<libc::sockaddr_in6>() as u32;
                    let mut pi: libc::in6_pktinfo = zeroed();
                    pi.ipi6_ifindex = self.ifindex as _;
                    if let Some(IpAddr::V6(s)) = src {
                        pi.ipi6_addr.s6_addr = s.octets();
                    }
                    control(&mut msg, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &pi);
                }
            }
            if libc::sendmsg(self.fd, &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// The next packet's OSPF part, copied into `buf`.
    pub fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<(Meta, &'a [u8])> {
        unsafe {
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            let mut cbuf = [0u64; 32];
            let mut a6: libc::sockaddr_in6 = zeroed();
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = size_of_val(&cbuf) as _;
            msg.msg_name = (&mut a6 as *mut libc::sockaddr_in6).cast();
            msg.msg_namelen = size_of::<libc::sockaddr_in6>() as u32;
            let n = libc::recvmsg(self.fd, &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let pkt = &buf[..n as usize];
            if !self.v6 {
                let hl = pkt.first().map_or(0, |b| (b & 15) as usize * 4);
                if hl < 20 || pkt.len() < hl {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let a = |at| IpAddr::from(Ipv4Addr::from(crate::wire::be32(pkt, at)));
                return Ok((Meta { src: a(12), dst: a(16), ttl: pkt[8] }, &pkt[hl..]));
            }
            let mut m = Meta { src: Ipv6Addr::from(a6.sin6_addr.s6_addr).into(), dst: Ipv6Addr::UNSPECIFIED.into(), ttl: 0 };
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::IPPROTO_IPV6 {
                    match (*c).cmsg_type {
                        libc::IPV6_PKTINFO => {
                            let pi: libc::in6_pktinfo = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast());
                            m.dst = Ipv6Addr::from(pi.ipi6_addr.s6_addr).into();
                        }
                        libc::IPV6_HOPLIMIT => {
                            m.ttl = std::ptr::read_unaligned::<i32>(libc::CMSG_DATA(c).cast()) as u8;
                        }
                        _ => {}
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            Ok((m, pkt))
        }
    }
}

unsafe fn control<T>(msg: &mut libc::msghdr, level: i32, kind: i32, v: &T) {
    msg.msg_controllen = libc::CMSG_SPACE(size_of::<T>() as u32) as _;
    let c = libc::CMSG_FIRSTHDR(msg);
    (*c).cmsg_level = level;
    (*c).cmsg_type = kind;
    (*c).cmsg_len = libc::CMSG_LEN(size_of::<T>() as u32) as _;
    std::ptr::copy_nonoverlapping((v as *const T).cast::<u8>(), libc::CMSG_DATA(c), size_of::<T>());
}

/// A socket for IS-IS, which runs directly over the link layer.
pub struct IsisSocket {
    fd: RawFd,
    ifindex: u32,
}

impl Drop for IsisSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

const LLC: [u8; 3] = [0xfe, 0xfe, 0x03];

impl IsisSocket {
    pub fn open(ifindex: u32, groups: &[[u8; 6]]) -> io::Result<IsisSocket> {
        // Protocol 0: nothing arrives until the filter is in place.
        let fd = check(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
        let s = IsisSocket { fd, ifindex };
        let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut prog = [
            ins(0x28, 0, 0, 0xffff_f004), // A = packet type
            ins(0x15, 3, 0, 4),           // outgoing: drop
            ins(0x28, 0, 0, 0),           // A = first two bytes
            ins(0x15, 0, 1, 0xfefe),
            ins(0x06, 0, 0, 0xffff_ffff),
            ins(0x06, 0, 0, 0),
        ];
        let f = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
        opt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &f)?;
        let _ = opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(8 << 20));
        let _ = opt(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, &6i32);
        unsafe {
            let mut a: libc::sockaddr_ll = zeroed();
            a.sll_family = libc::AF_PACKET as u16;
            a.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            a.sll_ifindex = ifindex as i32;
            check(libc::bind(fd, (&a as *const libc::sockaddr_ll).cast(), size_of::<libc::sockaddr_ll>() as u32))?;
            for g in groups {
                let mut m: libc::packet_mreq = zeroed();
                m.mr_ifindex = ifindex as i32;
                m.mr_type = libc::PACKET_MR_MULTICAST as u16;
                m.mr_alen = 6;
                m.mr_address[..6].copy_from_slice(g);
                opt(fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &m)?;
            }
        }
        Ok(s)
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    pub fn send(&self, dst: [u8; 6], pdu: &[u8]) -> io::Result<()> {
        unsafe {
            let mut a: libc::sockaddr_ll = zeroed();
            a.sll_family = libc::AF_PACKET as u16;
            a.sll_ifindex = self.ifindex as i32;
            a.sll_halen = 6;
            a.sll_addr[..6].copy_from_slice(&dst);
            // 802.3 has the length here; frames too long for that use a type instead.
            let len = pdu.len() + LLC.len();
            a.sll_protocol = if len <= 1500 { len as u16 } else { 0x8870 }.to_be();
            let mut iov = [
                libc::iovec { iov_base: LLC.as_ptr() as *mut _, iov_len: LLC.len() },
                libc::iovec { iov_base: pdu.as_ptr() as *mut _, iov_len: pdu.len() },
            ];
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = (&mut a as *mut libc::sockaddr_ll).cast();
            msg.msg_namelen = size_of::<libc::sockaddr_ll>() as u32;
            msg.msg_iov = iov.as_mut_ptr();
            msg.msg_iovlen = 2;
            if libc::sendmsg(self.fd, &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// The next PDU, perhaps followed by padding, and the sender's address.
    pub fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<([u8; 6], &'a [u8])> {
        unsafe {
            let mut a: libc::sockaddr_ll = zeroed();
            let mut l = size_of::<libc::sockaddr_ll>() as u32;
            let n = libc::recvfrom(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0, (&mut a as *mut libc::sockaddr_ll).cast(), &mut l);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let p = &buf[..n as usize];
            match p.strip_prefix(&LLC) {
                Some(p) => Ok((a.sll_addr[..6].try_into().unwrap_or_default(), p)),
                None => Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}
