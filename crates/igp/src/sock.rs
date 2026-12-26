//! Raw sockets, one for each interface. Being bound to the interface also puts
//! them into its VRF, if the kernel is not too old for that.

use module_api::kernel::{vrfs_are_new, vrfs_hide_interfaces};
use proto_rt::sock::{setopt, strip_ipv4};
use proto_rt::{SendOpt, Sock};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockFilter, Socket, Type};
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use sys::message::{receive, send, Control};
use sys::Link;
use zerocopy::{Immutable, IntoBytes};

/// Room for a burst of updates, and before other traffic. Without privilege the defaults stay.
fn prefer(s: &Socket, send: bool) {
    let _ = setopt(s, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(8 << 20));
    if send {
        let _ = setopt(s, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &(4 << 20));
    }
    let _ = s.set_priority(6);
}

/// A packet that arrived.
#[derive(Clone, Copy, Debug)]
pub struct Meta {
    pub src: IpAddr,
    pub dst: IpAddr,
}

const OSPF: u8 = 89;

/// A socket for IP protocol 89.
pub struct OspfSocket {
    sock: Sock,
    ifindex: u32,
    vrf: u32,
    bound: bool,
}

/// What there is to know about an [`OspfSocket`] besides the descriptor.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    v6: bool,
    device: u32,
    ifindex: u32,
    vrf: u32,
    bound: bool,
}

impl AsFd for OspfSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.sock.as_fd()
    }
}

impl OspfSocket {
    /// `vrf`: the device of the VRF that the interface is in, 0 for the default.
    pub fn open(v6: bool, name: &str, ifindex: u32, vrf: u32) -> io::Result<OspfSocket> {
        // Then it gets the packets of other interfaces as well, see `recv`.
        let hidden = if v6 { vrfs_are_new() } else { vrfs_hide_interfaces() };
        let bind = vrf == 0 || !hidden;
        let sock = Sock::raw(v6, OSPF)?.control_traffic()?;
        let sock = if bind { sock.device(name)? } else { sock };
        let s = sock.socket();
        prefer(s, true);
        if v6 {
            s.set_multicast_hops_v6(1)?;
            s.set_multicast_loop_v6(false)?;
            s.set_multicast_if_v6(ifindex)?;
        } else {
            s.set_multicast_ttl_v4(1)?;
            s.set_multicast_loop_v4(false)?;
            setopt(s, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_DONT)?;
        }
        Ok(OspfSocket { sock, ifindex, vrf, bound: bind })
    }

    /// One that another process has given to us, see [`OspfSocket::origin`].
    pub fn from_fd(fd: OwnedFd, o: Origin) -> OspfSocket {
        OspfSocket { sock: Sock::from_fd(fd, o.v6, o.device), ifindex: o.ifindex, vrf: o.vrf, bound: o.bound }
    }

    pub fn origin(&self) -> Origin {
        Origin { v6: self.sock.is_ipv6(), device: self.sock.device_index(), ifindex: self.ifindex, vrf: self.vrf, bound: self.bound }
    }

    pub fn fd(&self) -> RawFd {
        self.sock.fd()
    }

    /// Join or leave a multicast group.
    pub fn member(&self, group: IpAddr, on: bool) -> io::Result<()> {
        if on {
            return self.sock.join_in(group, self.ifindex, self.vrf);
        }
        match self.sock.leave(group, self.ifindex) {
            Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(()),
            r => r,
        }
    }

    pub fn send(&self, src: Option<IpAddr>, dst: IpAddr, pkt: &[u8]) -> io::Result<()> {
        self.sock.send(pkt, SocketAddr::new(dst, 0), SendOpt { src, ifindex: self.ifindex, ttl: None })
    }

    /// The next packet's OSPF part, copied into `buf`.
    pub fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<(Meta, &'a [u8])> {
        let m = loop {
            let m = self.sock.recv(buf)?.ok_or(io::ErrorKind::WouldBlock)?;
            if m.ifindex == self.ifindex || self.bound {
                break m;
            }
        };
        let dst = m.dst.ok_or(io::ErrorKind::InvalidData)?;
        let mut pkt = &buf[..m.len];
        if !self.sock.is_ipv6() {
            pkt = strip_ipv4(pkt).ok_or(io::ErrorKind::InvalidData)?.1;
        }
        Ok((Meta { src: m.src.ip(), dst }, pkt))
    }
}

/// A socket for IS-IS, which runs directly over the link layer.
pub struct IsisSocket {
    s: Socket,
    ifindex: u32,
}

impl AsFd for IsisSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.s.as_fd()
    }
}

const LLC: [u8; 3] = [0xfe, 0xfe, 0x03];

/// `struct packet_mreq`
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Member {
    ifindex: u32,
    kind: u16,
    len: u16,
    address: [u8; 8],
}

impl IsisSocket {
    pub fn open(ifindex: u32, groups: &[[u8; 6]]) -> io::Result<IsisSocket> {
        // Protocol 0: nothing arrives until the filter is in place.
        let s = Socket::new_raw(Domain::PACKET, Type::DGRAM.nonblocking().cloexec(), Some(Protocol::from(0)))?;
        let ins = SockFilter::new;
        s.attach_filter(&[
            ins(0x28, 0, 0, 0xffff_f004), // A = packet type
            ins(0x15, 3, 0, 4),           // outgoing: drop
            ins(0x28, 0, 0, 0),           // A = first two bytes
            ins(0x15, 0, 1, 0xfefe),
            ins(0x06, 0, 0, 0xffff_ffff),
            ins(0x06, 0, 0, 0),
        ])?;
        prefer(&s, false);
        sys::bind(&s, &Link { protocol: libc::ETH_P_ALL as u16, ifindex, ..Link::default() }.into())?;
        for g in groups {
            let mut m = Member { ifindex, kind: libc::PACKET_MR_MULTICAST as u16, len: 6, address: [0; 8] };
            m.address[..6].copy_from_slice(g);
            setopt(&s, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &m)?;
        }
        Ok(IsisSocket { s, ifindex })
    }

    /// One that another process has given to us.
    pub fn from_fd(fd: OwnedFd, ifindex: u32) -> IsisSocket {
        IsisSocket { s: fd.into(), ifindex }
    }

    pub fn fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }

    pub fn send(&self, dst: [u8; 6], pdu: &[u8]) -> io::Result<()> {
        // 802.3 has the length here; frames too long for that use a type instead.
        let len = pdu.len() + LLC.len();
        let mut a = Link { protocol: if len <= 1500 { len as u16 } else { 0x8870 }, ifindex: self.ifindex, len: 6, addr: [0; 8] };
        a.addr[..6].copy_from_slice(&dst);
        send(&self.s, &a.into(), &[IoSlice::new(&LLC), IoSlice::new(pdu)], &Control::<0>::default()).map(drop)
    }

    /// The next PDU, perhaps followed by padding, and the sender's address.
    pub fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<([u8; 6], &'a [u8])> {
        let (n, from) = receive(&self.s, buf, &mut Control::<0>::default())?;
        let from = from.to_link().unwrap_or_default().addr;
        match buf[..n].strip_prefix(&LLC) {
            Some(p) => Ok((from[..6].try_into().unwrap_or_default(), p)),
            None => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
