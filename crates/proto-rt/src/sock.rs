//! Sockets with the options routing protocols need. All are non-blocking.

use socket2::{Domain, InterfaceIndexOrAddress, MsgHdr, Protocol, SockAddr, SockFilter, Socket, Type};
use std::io::{self, IoSlice, Read};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};

pub struct Sock {
    s: Socket,
    v6: bool,
}

/// About a received packet.
#[derive(Clone, Copy, Debug)]
pub struct Meta {
    pub len: usize,
    pub src: SocketAddr,
    pub dst: Option<IpAddr>,
    pub ifindex: u32,
    pub ttl: Option<u8>,
}

/// Choices for one packet. Zero or `None` leaves them to the kernel.
#[derive(Clone, Copy, Debug, Default)]
pub struct SendOpt {
    pub src: Option<IpAddr>,
    pub ifindex: u32,
    pub ttl: Option<u8>,
}

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Set an option that `socket2` does not have.
pub fn setopt<T>(fd: RawFd, level: i32, name: i32, v: &T) -> io::Result<()> {
    check(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            v as *const T as *const _,
            size_of::<T>() as _,
        )
    })
    .map(drop)
}

/// An address of the link layer, for packet sockets.
pub fn link_addr(a: libc::sockaddr_ll) -> SockAddr {
    // SAFETY: the storage has room for every kind of address.
    let r = unsafe {
        SockAddr::try_init(|to, len| {
            *to.cast() = a;
            *len = size_of::<libc::sockaddr_ll>() as _;
            Ok(())
        })
    };
    r.expect("nothing that can fail").1
}

/// Receive a packet with what the kernel tells about it. `None`: nothing there.
/// `other` gets the control messages that have no place in [`Meta`]: level, type and data.
pub fn receive(
    fd: RawFd,
    buf: &mut [u8],
    mut other: impl FnMut(i32, i32, &[u8]),
) -> io::Result<Option<Meta>> {
    /// SAFETY: `T` has to be valid for all bytes.
    unsafe fn get<T>(d: &[u8]) -> Option<T> {
        (d.len() >= size_of::<T>()).then(|| std::ptr::read_unaligned(d.as_ptr().cast()))
    }
    let mut ctl = [0u64; 64];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: all pointers are valid for the call, and the kernel fills in the lengths.
    unsafe {
        let mut m: libc::msghdr = zeroed();
        let r = SockAddr::try_init(|from, len| {
            m.msg_name = from.cast();
            m.msg_namelen = *len;
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            m.msg_control = ctl.as_mut_ptr().cast();
            m.msg_controllen = size_of_val(&ctl) as _;
            let n = libc::recvmsg(fd, &mut m, 0);
            *len = m.msg_namelen;
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        let (len, from) = match r {
            Err(e) if would_block(&e) => return Ok(None),
            r => r?,
        };
        let mut meta = Meta {
            len,
            src: from
                .as_socket()
                .unwrap_or(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)),
            dst: None,
            ifindex: 0,
            ttl: None,
        };
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            let p = libc::CMSG_DATA(c);
            let len = (*c).cmsg_len as usize - (p as usize - c as usize);
            let d = std::slice::from_raw_parts(p, len);
            match ((*c).cmsg_level, (*c).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    if let Some(i) = get::<libc::in_pktinfo>(d) {
                        meta.ifindex = i.ipi_ifindex as u32;
                        meta.dst = Some(Ipv4Addr::from(u32::from_be(i.ipi_addr.s_addr)).into());
                    }
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    if let Some(i) = get::<libc::in6_pktinfo>(d) {
                        meta.ifindex = i.ipi6_ifindex;
                        meta.dst = Some(Ipv6Addr::from(i.ipi6_addr.s6_addr).into());
                    }
                }
                (libc::IPPROTO_IP, libc::IP_TTL) | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => {
                    meta.ttl = get::<i32>(d).map(|t| t as u8);
                }
                (level, ty) => other(level, ty, d),
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
        Ok(Some(meta))
    }
}

#[repr(align(8))]
struct Control([u8; 256]);

impl Sock {
    fn new(v6: bool, ty: Type, proto: Option<Protocol>) -> io::Result<Sock> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let s = Socket::new_raw(domain, ty.nonblocking().cloexec(), proto)?;
        if v6 && ty != Type::RAW {
            s.set_only_v6(true)?;
        }
        Ok(Sock { s, v6 })
    }
    pub fn udp(v6: bool) -> io::Result<Sock> {
        let s = Sock::new(v6, Type::DGRAM, None)?;
        s.packet_info()?;
        Ok(s)
    }
    /// An IPv4 raw socket delivers packets with their IP header.
    pub fn raw(v6: bool, proto: u8) -> io::Result<Sock> {
        let s = Sock::new(v6, Type::RAW, Some(Protocol::from(proto as i32)))?;
        s.packet_info()?;
        Ok(s)
    }
    pub fn tcp(v6: bool) -> io::Result<Sock> {
        Sock::new(v6, Type::STREAM, None)
    }
    /// Whole Ethernet frames of one type, on one interface.
    pub fn packet(ethertype: u16, ifindex: u32) -> io::Result<Sock> {
        let s = Socket::new_raw(
            Domain::PACKET,
            Type::RAW.nonblocking().cloexec(),
            Some(Protocol::from(0)),
        )?;
        s.bind(&link_addr(libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as _,
            sll_protocol: ethertype.to_be(),
            sll_ifindex: ifindex as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        }))?;
        Ok(Sock { s, v6: false })
    }

    /// On a packet socket: let only unfragmented UDP packets to one of two ports
    /// through. IPv6 packets must not have extension headers.
    pub fn only_udp_ports(&self, v6: bool, ports: [u16; 2]) -> io::Result<()> {
        const LDH: u16 = (libc::BPF_LD | libc::BPF_H | libc::BPF_ABS) as u16;
        const LDB: u16 = (libc::BPF_LD | libc::BPF_B | libc::BPF_ABS) as u16;
        const LDH_IND: u16 = (libc::BPF_LD | libc::BPF_H | libc::BPF_IND) as u16;
        const LDX_IHL: u16 = (libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH) as u16;
        const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        const JSET: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
        const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
        let i = |code, k: u32, jt, jf| SockFilter::new(code, jt, jf, k);
        let (a, b) = (ports[0] as u32, ports[1] as u32);
        // Offsets count from the start of the Ethernet header.
        let v4 = [
            i(LDB, 23, 0, 0),
            i(JEQ, 17, 0, 6),
            i(LDH, 20, 0, 0),
            i(JSET, 0x1fff, 4, 0),
            i(LDX_IHL, 14, 0, 0),
            i(LDH_IND, 16, 0, 0),
            i(JEQ, a, 2, 0),
            i(JEQ, b, 1, 0),
            i(RET, 0, 0, 0),
            i(RET, 0x40000, 0, 0),
        ];
        let v6_prog = [
            i(LDB, 20, 0, 0),
            i(JEQ, 17, 0, 3),
            i(LDH, 56, 0, 0),
            i(JEQ, a, 2, 0),
            i(JEQ, b, 1, 0),
            i(RET, 0, 0, 0),
            i(RET, 0x40000, 0, 0),
        ];
        self.s.attach_filter(if v6 { &v6_prog } else { &v4 })
    }

    /// For options that have no method here.
    pub fn socket(&self) -> &Socket {
        &self.s
    }
    pub fn fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }
    pub fn is_ipv6(&self) -> bool {
        self.v6
    }
    fn opt(&self, level: i32, name: i32, v: i32) -> io::Result<()> {
        setopt(self.fd(), level, name, &v)
    }
    fn packet_info(&self) -> io::Result<()> {
        if self.v6 {
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
            self.s.set_recv_hoplimit_v6(true)
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
            self.opt(libc::IPPROTO_IP, libc::IP_RECVTTL, 1)
        }
    }

    pub fn reuse(self) -> io::Result<Sock> {
        self.s.set_reuse_address(true)?;
        Ok(self)
    }
    /// Restrict to an interface or VRF. An empty name lifts the restriction.
    pub fn device(self, name: &str) -> io::Result<Sock> {
        self.s
            .bind_device(Some(name.as_bytes()).filter(|n| !n.is_empty()))?;
        Ok(self)
    }
    pub fn bind(self, a: SocketAddr) -> io::Result<Sock> {
        self.s.bind(&a.into())?;
        Ok(self)
    }
    /// Bind to a port on all addresses.
    pub fn port(self, port: u16) -> io::Result<Sock> {
        let any = if self.v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        self.bind(SocketAddr::new(any, port))
    }
    /// TTL or hop limit of unicast and multicast packets.
    pub fn ttl(self, ttl: u8) -> io::Result<Sock> {
        self.unicast_ttl(ttl)?;
        if self.v6 {
            self.s.set_multicast_hops_v6(ttl.into())?;
        } else {
            self.s.set_multicast_ttl_v4(ttl.into())?;
        }
        Ok(self)
    }
    pub fn unicast_ttl(&self, ttl: u8) -> io::Result<()> {
        if self.v6 {
            self.s.set_unicast_hops_v6(ttl.into())
        } else {
            self.s.set_ttl_v4(ttl.into())
        }
    }
    /// Drop packets that arrive with a lower TTL (GTSM, RFC 5082).
    pub fn min_ttl(&self, ttl: u8) -> io::Result<()> {
        if self.v6 {
            self.s.set_min_hopcount_v6(ttl.into())
        } else {
            self.s.set_min_ttl_v4(ttl.into())
        }
    }
    /// Mark packets as network control traffic (DSCP CS6).
    pub fn control_traffic(self) -> io::Result<Sock> {
        if self.v6 {
            self.s.set_tclass_v6(0xc0)?;
        } else {
            self.s.set_tos_v4(0xc0)?;
        }
        Ok(self)
    }
    /// Allow sending to broadcast addresses.
    pub fn broadcast(self) -> io::Result<Sock> {
        self.s.set_broadcast(true)?;
        Ok(self)
    }
    pub fn multicast_loop(self, on: bool) -> io::Result<Sock> {
        if self.v6 {
            self.s.set_multicast_loop_v6(on)?;
        } else {
            self.s.set_multicast_loop_v4(on)?;
            // Otherwise groups joined by others on this host are received too.
            self.s.set_multicast_all_v4(false)?;
        }
        Ok(self)
    }
    /// The kernel puts a checksum at this offset of outgoing IPv6 packets and
    /// verifies incoming ones.
    pub fn checksum_at(self, offset: i32) -> io::Result<Sock> {
        self.opt(libc::IPPROTO_IPV6, libc::IPV6_CHECKSUM, offset)?;
        Ok(self)
    }
    /// We supply the IPv4 header of outgoing packets ourselves.
    pub fn header_included(self) -> io::Result<Sock> {
        self.s.set_header_included_v4(true)?;
        Ok(self)
    }
    pub fn buffers(self, bytes: usize) -> io::Result<Sock> {
        self.s.set_recv_buffer_size(bytes)?;
        self.s.set_send_buffer_size(bytes)?;
        Ok(self)
    }

    /// Joining twice is no error.
    pub fn join(&self, group: IpAddr, ifindex: u32) -> io::Result<()> {
        let r = match group {
            IpAddr::V4(g) => self
                .s
                .join_multicast_v4_n(&g, &InterfaceIndexOrAddress::Index(ifindex)),
            IpAddr::V6(g) => self.s.join_multicast_v6(&g, ifindex),
        };
        match r {
            Err(e) if e.raw_os_error() == Some(libc::EADDRINUSE) => Ok(()),
            r => r,
        }
    }
    pub fn leave(&self, group: IpAddr, ifindex: u32) -> io::Result<()> {
        match group {
            IpAddr::V4(g) => self
                .s
                .leave_multicast_v4_n(&g, &InterfaceIndexOrAddress::Index(ifindex)),
            IpAddr::V6(g) => self.s.leave_multicast_v6(&g, ifindex),
        }
    }

    /// Receive a packet. `None`: nothing there.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<Meta>> {
        receive(self.fd(), buf, |_, _, _| {})
    }

    pub fn send(&self, data: &[u8], mut to: SocketAddr, o: SendOpt) -> io::Result<()> {
        if let SocketAddr::V6(a) = &mut to {
            if o.ifindex != 0 {
                a.set_scope_id(o.ifindex);
            }
        }
        unsafe {
            let mut ctl = Control([0; 256]);
            let mut used = 0usize;
            let mut put = |level: i32, ty: i32, d: &[u8]| {
                let h = ctl.0.as_mut_ptr().add(used) as *mut libc::cmsghdr;
                (*h).cmsg_level = level;
                (*h).cmsg_type = ty;
                (*h).cmsg_len = libc::CMSG_LEN(d.len() as _) as _;
                std::ptr::copy_nonoverlapping(d.as_ptr(), libc::CMSG_DATA(h), d.len());
                used += libc::CMSG_SPACE(d.len() as _) as usize;
            };
            fn raw<T>(v: &T) -> &[u8] {
                unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }
            }
            if self.v6 {
                if o.src.is_some() || o.ifindex != 0 {
                    let a = if let Some(IpAddr::V6(a)) = o.src {
                        a
                    } else {
                        Ipv6Addr::UNSPECIFIED
                    };
                    let i = libc::in6_pktinfo {
                        ipi6_addr: libc::in6_addr {
                            s6_addr: a.octets(),
                        },
                        ipi6_ifindex: o.ifindex,
                    };
                    put(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, raw(&i));
                }
                if let Some(t) = o.ttl {
                    put(libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT, raw(&(t as i32)));
                }
            } else {
                if o.src.is_some() || o.ifindex != 0 {
                    let a = if let Some(IpAddr::V4(a)) = o.src {
                        a
                    } else {
                        Ipv4Addr::UNSPECIFIED
                    };
                    let i = libc::in_pktinfo {
                        ipi_ifindex: o.ifindex as i32,
                        ipi_spec_dst: libc::in_addr {
                            s_addr: u32::from(a).to_be(),
                        },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    put(libc::IPPROTO_IP, libc::IP_PKTINFO, raw(&i));
                }
                if let Some(t) = o.ttl {
                    put(libc::IPPROTO_IP, libc::IP_TTL, raw(&(t as i32)));
                }
            }
            let (to, data) = (to.into(), [IoSlice::new(data)]);
            let mut m = MsgHdr::new().with_addr(&to).with_buffers(&data);
            if used > 0 {
                m = m.with_control(&ctl.0[..used]);
            }
            self.s.sendmsg(&m, libc::MSG_NOSIGNAL).map(drop)
        }
    }

    /// Read from a stream or a packet socket. `None`: nothing there now; `Some(0)`: closed.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match (&self.s).read(buf) {
            Err(e) if would_block(&e) => Ok(None),
            r => r.map(Some),
        }
    }
    /// Write to a stream or a packet socket. Returns how much was taken.
    pub fn write(&self, data: &[u8]) -> io::Result<usize> {
        match self.s.send_with_flags(data, libc::MSG_NOSIGNAL) {
            Err(e) if would_block(&e) => Ok(0),
            r => r,
        }
    }

    pub fn listen(&self) -> io::Result<()> {
        self.s.listen(128)
    }
    pub fn accept(&self) -> io::Result<Option<(Sock, SocketAddr)>> {
        match self.s.accept4(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) {
            Err(e) if would_block(&e) => Ok(None),
            Err(e) => Err(e),
            Ok((s, a)) => Ok(a.as_socket().map(|a| (Sock { s, v6: self.v6 }, a))),
        }
    }
    /// Start connecting. The socket becomes writable when the outcome is known;
    /// see [`Sock::take_error`].
    pub fn connect(&self, to: SocketAddr) -> io::Result<()> {
        match self.s.connect(&to.into()) {
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => Ok(()),
            r => r,
        }
    }
    pub fn take_error(&self) -> io::Result<()> {
        self.s.take_error()?.map_or(Ok(()), Err)
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let a = self.s.local_addr()?;
        a.as_socket().ok_or(io::ErrorKind::InvalidData.into())
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        let a = self.s.peer_addr()?;
        a.as_socket().ok_or(io::ErrorKind::InvalidData.into())
    }
    pub fn no_delay(&self) -> io::Result<()> {
        self.s.set_tcp_nodelay(true)
    }
    /// Sign and verify TCP segments to and from `peer` (RFC 2385). An empty key
    /// turns it off.
    pub fn tcp_md5(&self, peer: IpAddr, key: &str) -> io::Result<()> {
        #[repr(C)]
        struct Md5Sig {
            addr: libc::sockaddr_storage,
            flags: u8,
            prefixlen: u8,
            keylen: u16,
            ifindex: i32,
            key: [u8; 80],
        }
        if key.len() > 80 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the password is longer than 80 characters",
            ));
        }
        let addr = SockAddr::from(SocketAddr::new(peer, 0));
        let m = Md5Sig {
            // SAFETY: a `SockAddr` always has the size of the storage.
            addr: unsafe { *addr.as_ptr().cast() },
            flags: 0,
            prefixlen: 0,
            keylen: key.len() as u16,
            ifindex: 0,
            key: crate::cli::fixed(key),
        };
        match setopt(self.fd(), libc::IPPROTO_TCP, libc::TCP_MD5SIG, &m) {
            // There was no key to remove.
            Err(e) if key.is_empty() && e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            r => r,
        }
    }
}

/// Split an IPv4 packet from a raw socket into its header and payload.
pub fn strip_ipv4(p: &[u8]) -> Option<(&[u8], &[u8])> {
    let hl = (*p.first()? & 15) as usize * 4;
    if hl < 20 {
        None
    } else {
        p.split_at_checked(hl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_info_both_ways() {
        let a = Sock::udp(false)
            .unwrap()
            .bind("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let b = Sock::udp(false).unwrap().port(0).unwrap();
        let to = a.local_addr().unwrap();
        b.send(
            b"hi",
            to,
            SendOpt {
                src: Some("127.0.0.9".parse().unwrap()),
                ifindex: 0,
                ttl: Some(7),
            },
        )
        .unwrap();
        let mut buf = [0; 10];
        let m = a.recv(&mut buf).unwrap().unwrap();
        assert_eq!(
            (m.len, m.src.ip().to_string().as_str(), m.dst, m.ttl),
            (2, "127.0.0.9", Some(to.ip()), Some(7))
        );
        assert!(m.ifindex != 0);
        assert!(a.recv(&mut buf).unwrap().is_none());
    }
}
