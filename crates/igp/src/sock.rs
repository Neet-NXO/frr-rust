//! Raw sockets, one for each interface. Being bound to the interface also puts
//! them into its VRF.

use proto_rt::sock::{link_addr, setopt, strip_ipv4};
use proto_rt::{SendOpt, Sock};
use socket2::{Domain, Protocol, SockFilter, Socket, Type};
use std::io::{self, IoSlice};
use std::mem::{zeroed, MaybeUninit};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};

/// Room for a burst of updates, and before other traffic. Without privilege the defaults stay.
fn prefer(s: &Socket, send: bool) {
    let fd = s.as_raw_fd();
    let _ = setopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(8 << 20));
    if send {
        let _ = setopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &(4 << 20));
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
}

impl OspfSocket {
    pub fn open(v6: bool, name: &str, ifindex: u32) -> io::Result<OspfSocket> {
        let sock = Sock::raw(v6, OSPF)?.device(name)?.control_traffic()?;
        let s = sock.socket();
        prefer(s, true);
        if v6 {
            s.set_multicast_hops_v6(1)?;
            s.set_multicast_loop_v6(false)?;
            s.set_multicast_if_v6(ifindex)?;
        } else {
            s.set_multicast_ttl_v4(1)?;
            s.set_multicast_loop_v4(false)?;
            setopt(sock.fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_DONT)?;
        }
        Ok(OspfSocket { sock, ifindex })
    }

    pub fn fd(&self) -> RawFd {
        self.sock.fd()
    }

    /// Join or leave a multicast group.
    pub fn member(&self, group: IpAddr, on: bool) -> io::Result<()> {
        if on {
            return self.sock.join(group, self.ifindex);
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
        let m = self.sock.recv(buf)?.ok_or(io::ErrorKind::WouldBlock)?;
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

const LLC: [u8; 3] = [0xfe, 0xfe, 0x03];

fn to_link(ifindex: u32, protocol: u16) -> libc::sockaddr_ll {
    // SAFETY: made of integers.
    let mut a: libc::sockaddr_ll = unsafe { zeroed() };
    a.sll_family = libc::AF_PACKET as u16;
    a.sll_protocol = protocol.to_be();
    a.sll_ifindex = ifindex as i32;
    a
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
        s.bind(&link_addr(to_link(ifindex, libc::ETH_P_ALL as u16)))?;
        for g in groups {
            let mut m = libc::packet_mreq {
                mr_ifindex: ifindex as i32,
                mr_type: libc::PACKET_MR_MULTICAST as u16,
                mr_alen: 6,
                mr_address: [0; 8],
            };
            m.mr_address[..6].copy_from_slice(g);
            setopt(s.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &m)?;
        }
        Ok(IsisSocket { s, ifindex })
    }

    pub fn fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }

    pub fn send(&self, dst: [u8; 6], pdu: &[u8]) -> io::Result<()> {
        // 802.3 has the length here; frames too long for that use a type instead.
        let len = pdu.len() + LLC.len();
        let mut a = to_link(self.ifindex, if len <= 1500 { len as u16 } else { 0x8870 });
        a.sll_halen = 6;
        a.sll_addr[..6].copy_from_slice(&dst);
        self.s.send_to_vectored(&[IoSlice::new(&LLC), IoSlice::new(pdu)], &link_addr(a)).map(drop)
    }

    /// The next PDU, perhaps followed by padding, and the sender's address.
    pub fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<([u8; 6], &'a [u8])> {
        // SAFETY: the same layout, and only bytes that are initialized are written to it.
        let raw = unsafe { &mut *(buf as *mut [u8] as *mut [MaybeUninit<u8>]) };
        let (n, from) = self.s.recv_from(raw)?;
        // SAFETY: a packet socket gives addresses of this kind, and there is room for one in any case.
        let a: libc::sockaddr_ll = unsafe { *from.as_ptr().cast() };
        match buf[..n].strip_prefix(&LLC) {
            Some(p) => Ok((a.sll_addr[..6].try_into().unwrap_or_default(), p)),
            None => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
