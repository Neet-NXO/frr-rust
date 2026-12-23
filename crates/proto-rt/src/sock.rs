//! Sockets with the options routing protocols need. All are non-blocking.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub struct Sock {
    fd: OwnedFd,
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

fn to_c(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut s: libc::sockaddr_storage = unsafe { zeroed() };
    let p = &mut s as *mut _;
    let len = match a {
        SocketAddr::V4(a) => unsafe {
            *(p as *mut libc::sockaddr_in) = libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*a.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            size_of::<libc::sockaddr_in>()
        },
        SocketAddr::V6(a) => unsafe {
            *(p as *mut libc::sockaddr_in6) = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as _,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: a.ip().octets(),
                },
                sin6_scope_id: a.scope_id(),
            };
            size_of::<libc::sockaddr_in6>()
        },
    };
    (s, len as _)
}

fn from_c(s: &libc::sockaddr_storage) -> Option<SocketAddr> {
    let p = s as *const _;
    match s.ss_family as i32 {
        libc::AF_INET => {
            let a = unsafe { &*(p as *const libc::sockaddr_in) };
            Some(
                SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                    u16::from_be(a.sin_port),
                )
                .into(),
            )
        }
        libc::AF_INET6 => {
            let a = unsafe { &*(p as *const libc::sockaddr_in6) };
            Some(
                SocketAddrV6::new(
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                    0,
                    a.sin6_scope_id,
                )
                .into(),
            )
        }
        _ => None,
    }
}

#[repr(align(8))]
struct Control([u8; 256]);

impl Sock {
    fn new(v6: bool, ty: i32, proto: i32) -> io::Result<Sock> {
        let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = check(unsafe {
            libc::socket(family, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto)
        })?;
        let s = Sock {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            v6,
        };
        if v6 && ty != libc::SOCK_RAW {
            s.opt(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
        }
        Ok(s)
    }
    pub fn udp(v6: bool) -> io::Result<Sock> {
        let s = Sock::new(v6, libc::SOCK_DGRAM, 0)?;
        s.packet_info()?;
        Ok(s)
    }
    /// An IPv4 raw socket delivers packets with their IP header.
    pub fn raw(v6: bool, proto: u8) -> io::Result<Sock> {
        let s = Sock::new(v6, libc::SOCK_RAW, proto as i32)?;
        s.packet_info()?;
        Ok(s)
    }
    pub fn tcp(v6: bool) -> io::Result<Sock> {
        Sock::new(v6, libc::SOCK_STREAM, 0)
    }
    /// Whole Ethernet frames of one type, on one interface.
    pub fn packet(ethertype: u16, ifindex: u32) -> io::Result<Sock> {
        let p = ethertype.to_be();
        let fd = check(unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        })?;
        let s = Sock {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            v6: false,
        };
        let a = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as _,
            sll_protocol: p,
            sll_ifindex: ifindex as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        check(unsafe {
            libc::bind(
                fd,
                &a as *const _ as *const _,
                size_of::<libc::sockaddr_ll>() as _,
            )
        })?;
        Ok(s)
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
        let i = |code, k: u32, jt, jf| libc::sock_filter { code, jt, jf, k };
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
        let prog: &[libc::sock_filter] = if v6 { &v6_prog } else { &v4 };
        let p = libc::sock_fprog {
            len: prog.len() as _,
            filter: prog.as_ptr() as *mut _,
        };
        self.setopt(libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &p)
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    pub fn is_ipv6(&self) -> bool {
        self.v6
    }
    fn setopt<T>(&self, level: i32, name: i32, v: &T) -> io::Result<()> {
        check(unsafe {
            libc::setsockopt(
                self.fd(),
                level,
                name,
                v as *const T as *const _,
                size_of::<T>() as _,
            )
        })
        .map(drop)
    }
    fn opt(&self, level: i32, name: i32, v: i32) -> io::Result<()> {
        self.setopt(level, name, &v)
    }
    fn packet_info(&self) -> io::Result<()> {
        if self.v6 {
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1)
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
            self.opt(libc::IPPROTO_IP, libc::IP_RECVTTL, 1)
        }
    }

    pub fn reuse(self) -> io::Result<Sock> {
        self.opt(libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        Ok(self)
    }
    /// Restrict to an interface or VRF. An empty name lifts the restriction.
    pub fn device(self, name: &str) -> io::Result<Sock> {
        let n = name.as_bytes();
        check(unsafe {
            libc::setsockopt(
                self.fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                n.as_ptr() as *const _,
                n.len() as _,
            )
        })?;
        Ok(self)
    }
    pub fn bind(self, a: SocketAddr) -> io::Result<Sock> {
        let (s, l) = to_c(a);
        check(unsafe { libc::bind(self.fd(), &s as *const _ as *const _, l) })?;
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
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, ttl as i32)?;
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, ttl as i32)?;
        }
        Ok(self)
    }
    pub fn unicast_ttl(&self, ttl: u8) -> io::Result<()> {
        if self.v6 {
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, ttl as i32)
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_TTL, ttl as i32)
        }
    }
    /// Drop packets that arrive with a lower TTL (GTSM, RFC 5082).
    pub fn min_ttl(&self, ttl: u8) -> io::Result<()> {
        if self.v6 {
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_MINHOPCOUNT, ttl as i32)
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_MINTTL, ttl as i32)
        }
    }
    /// Mark packets as network control traffic (DSCP CS6).
    pub fn control_traffic(self) -> io::Result<Sock> {
        if self.v6 {
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, 0xc0)?;
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_TOS, 0xc0)?;
        }
        Ok(self)
    }
    /// Allow sending to broadcast addresses.
    pub fn broadcast(self) -> io::Result<Sock> {
        self.opt(libc::SOL_SOCKET, libc::SO_BROADCAST, 1)?;
        Ok(self)
    }
    pub fn multicast_loop(self, on: bool) -> io::Result<Sock> {
        if self.v6 {
            self.opt(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, on as i32)?;
        } else {
            self.opt(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, on as i32)?;
            // Otherwise groups joined by others on this host are received too.
            self.opt(libc::IPPROTO_IP, libc::IP_MULTICAST_ALL, 0)?;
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
        self.opt(libc::IPPROTO_IP, libc::IP_HDRINCL, 1)?;
        Ok(self)
    }
    pub fn buffers(self, bytes: i32) -> io::Result<Sock> {
        self.opt(libc::SOL_SOCKET, libc::SO_RCVBUF, bytes)?;
        self.opt(libc::SOL_SOCKET, libc::SO_SNDBUF, bytes)?;
        Ok(self)
    }

    fn membership(&self, group: IpAddr, ifindex: u32, join: bool) -> io::Result<()> {
        match group {
            IpAddr::V4(g) => {
                let m = libc::ip_mreqn {
                    imr_multiaddr: libc::in_addr {
                        s_addr: u32::from(g).to_be(),
                    },
                    imr_address: libc::in_addr { s_addr: 0 },
                    imr_ifindex: ifindex as i32,
                };
                self.setopt(
                    libc::IPPROTO_IP,
                    if join {
                        libc::IP_ADD_MEMBERSHIP
                    } else {
                        libc::IP_DROP_MEMBERSHIP
                    },
                    &m,
                )
            }
            IpAddr::V6(g) => {
                let m = libc::ipv6_mreq {
                    ipv6mr_multiaddr: libc::in6_addr {
                        s6_addr: g.octets(),
                    },
                    ipv6mr_interface: ifindex,
                };
                self.setopt(
                    libc::IPPROTO_IPV6,
                    if join {
                        libc::IPV6_ADD_MEMBERSHIP
                    } else {
                        libc::IPV6_DROP_MEMBERSHIP
                    },
                    &m,
                )
            }
        }
    }
    /// Joining twice is no error.
    pub fn join(&self, group: IpAddr, ifindex: u32) -> io::Result<()> {
        match self.membership(group, ifindex, true) {
            Err(e) if e.raw_os_error() == Some(libc::EADDRINUSE) => Ok(()),
            r => r,
        }
    }
    pub fn leave(&self, group: IpAddr, ifindex: u32) -> io::Result<()> {
        self.membership(group, ifindex, false)
    }

    /// Receive a packet. `None`: nothing there.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<Meta>> {
        unsafe {
            let mut from: libc::sockaddr_storage = zeroed();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut _,
                iov_len: buf.len(),
            };
            let mut ctl = Control([0; 256]);
            let mut m: libc::msghdr = zeroed();
            m.msg_name = &mut from as *mut _ as *mut _;
            m.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            m.msg_control = ctl.0.as_mut_ptr() as *mut _;
            m.msg_controllen = 256 as _;
            let n = libc::recvmsg(self.fd(), &mut m, 0);
            if n < 0 {
                let e = io::Error::last_os_error();
                return if would_block(&e) { Ok(None) } else { Err(e) };
            }
            let src = from_c(&from).unwrap_or(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
            let mut meta = Meta {
                len: n as usize,
                src,
                dst: None,
                ifindex: 0,
                ttl: None,
            };
            let mut c = libc::CMSG_FIRSTHDR(&m);
            while !c.is_null() {
                let d = libc::CMSG_DATA(c);
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                        let i = std::ptr::read_unaligned(d as *const libc::in_pktinfo);
                        meta.ifindex = i.ipi_ifindex as u32;
                        meta.dst = Some(Ipv4Addr::from(u32::from_be(i.ipi_addr.s_addr)).into());
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                        let i = std::ptr::read_unaligned(d as *const libc::in6_pktinfo);
                        meta.ifindex = i.ipi6_ifindex as u32;
                        meta.dst = Some(Ipv6Addr::from(i.ipi6_addr.s6_addr).into());
                    }
                    (libc::IPPROTO_IP, libc::IP_TTL)
                    | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => {
                        meta.ttl = Some(std::ptr::read_unaligned(d as *const i32) as u8);
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(&m, c);
            }
            Ok(Some(meta))
        }
    }

    pub fn send(&self, data: &[u8], to: SocketAddr, o: SendOpt) -> io::Result<()> {
        unsafe {
            let (mut addr, alen) = to_c(to);
            if self.v6 && o.ifindex != 0 {
                (*(&mut addr as *mut _ as *mut libc::sockaddr_in6)).sin6_scope_id = o.ifindex;
            }
            let mut iov = libc::iovec {
                iov_base: data.as_ptr() as *mut _,
                iov_len: data.len(),
            };
            let mut ctl = Control([0; 256]);
            let mut used = 0usize;
            let mut m: libc::msghdr = zeroed();
            m.msg_name = &mut addr as *mut _ as *mut _;
            m.msg_namelen = alen;
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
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
            if used > 0 {
                m.msg_control = ctl.0.as_mut_ptr() as *mut _;
                m.msg_controllen = used as _;
            }
            if libc::sendmsg(self.fd(), &m, libc::MSG_NOSIGNAL) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    /// Read from a stream or a packet socket. `None`: nothing there now; `Some(0)`: closed.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let n = unsafe { libc::recv(self.fd(), buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let e = io::Error::last_os_error();
        if would_block(&e) {
            Ok(None)
        } else {
            Err(e)
        }
    }
    /// Write to a stream or a packet socket. Returns how much was taken.
    pub fn write(&self, data: &[u8]) -> io::Result<usize> {
        let n = unsafe {
            libc::send(
                self.fd(),
                data.as_ptr() as *const _,
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if would_block(&e) {
            Ok(0)
        } else {
            Err(e)
        }
    }

    pub fn listen(&self) -> io::Result<()> {
        check(unsafe { libc::listen(self.fd(), 128) }).map(drop)
    }
    pub fn accept(&self) -> io::Result<Option<(Sock, SocketAddr)>> {
        unsafe {
            let mut a: libc::sockaddr_storage = zeroed();
            let mut l = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let fd = libc::accept4(
                self.fd(),
                &mut a as *mut _ as *mut _,
                &mut l,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            );
            if fd < 0 {
                let e = io::Error::last_os_error();
                return if would_block(&e) { Ok(None) } else { Err(e) };
            }
            let s = Sock {
                fd: OwnedFd::from_raw_fd(fd),
                v6: self.v6,
            };
            Ok(from_c(&a).map(|a| (s, a)))
        }
    }
    /// Start connecting. The socket becomes writable when the outcome is known;
    /// see [`Sock::take_error`].
    pub fn connect(&self, to: SocketAddr) -> io::Result<()> {
        let (s, l) = to_c(to);
        match check(unsafe { libc::connect(self.fd(), &s as *const _ as *const _, l) }) {
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => Ok(()),
            r => r.map(drop),
        }
    }
    pub fn take_error(&self) -> io::Result<()> {
        let mut e = 0i32;
        let mut l = 4;
        check(unsafe {
            libc::getsockopt(
                self.fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut e as *mut _ as *mut _,
                &mut l,
            )
        })?;
        if e == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(e))
        }
    }
    fn name(&self, peer: bool) -> io::Result<SocketAddr> {
        unsafe {
            let mut a: libc::sockaddr_storage = zeroed();
            let mut l = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let f = if peer {
                libc::getpeername
            } else {
                libc::getsockname
            };
            check(f(self.fd(), &mut a as *mut _ as *mut _, &mut l))?;
            from_c(&a).ok_or_else(|| io::ErrorKind::InvalidData.into())
        }
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.name(false)
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.name(true)
    }
    pub fn no_delay(&self) -> io::Result<()> {
        self.opt(libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)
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
        let m = Md5Sig {
            addr: to_c(SocketAddr::new(peer, 0)).0,
            flags: 0,
            prefixlen: 0,
            keylen: key.len() as u16,
            ifindex: 0,
            key: crate::cli::fixed(key),
        };
        match self.setopt(libc::IPPROTO_TCP, libc::TCP_MD5SIG, &m) {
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
