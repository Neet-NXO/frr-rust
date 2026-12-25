//! Minimal rtnetlink: sockets, message building and attribute parsing.

use rib_api::{Encap, Mac};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use rustix::net::{self as sock, netlink::SocketAddrNetlink, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use socket2::{SockFilter, SockRef};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

// Not (all) in the libc crate.
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;
pub const RTM_GETNEXTHOPBUCKET: u16 = 118;
pub const NHA_ID: u16 = 1;
/// In `RTA_METRICS`.
pub const RTAX_MTU: u16 = 2;
pub const NHA_GROUP: u16 = 2;
/// What spreads packets over a group: 0 a hash, 1 resilient.
const NHA_GROUP_TYPE: u16 = 3;
const NHA_RES_GROUP: u16 = 12;
pub const NHA_BLACKHOLE: u16 = 4;
pub const NHA_OIF: u16 = 5;
pub const NHA_GATEWAY: u16 = 6;
pub const NHA_ENCAP_TYPE: u16 = 7;
pub const NHA_ENCAP: u16 = 8;
pub const RTA_VIA: u16 = 18;
pub const RTA_NEWDST: u16 = 19;
pub const RTA_ENCAP_TYPE: u16 = 21;
pub const RTA_ENCAP: u16 = 22;
pub const RTA_NH_ID: u16 = 30;
pub const RTNH_F_ONLINK: u32 = 4;
pub const RTM_F_CLONED: u32 = 0x200;

/// Next hop objects insist on this.
pub const NLA_F_NESTED: u16 = 0x8000;

pub const AF_MPLS: u8 = 28;
pub const NDA_SRC_VNI: u16 = 11;
/// Not in `libc` for musl.
pub const NDA_MASTER: u16 = 9;
const NDA_NH_ID: u16 = 13;
pub const NDA_FDB_EXT_ATTRS: u16 = 14;
pub const NFEA_ACTIVITY_NOTIFY: u16 = 1;
pub const NHA_FDB: u16 = 11;

pub const RTNLGRP_NEIGH: u32 = 3;
pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub const RTNLGRP_IPV6_ROUTE: u32 = 11;
pub const RTNLGRP_IPV4_RULE: u32 = 8;
pub const RTNLGRP_IPV6_RULE: u32 = 19;
pub const RTNLGRP_NEXTHOP: u32 = 32;

const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;
const NETLINK_CAP_ACK: i32 = 10;
const NETLINK_EXT_ACK: i32 = 11;
const NETLINK_GET_STRICT_CHK: i32 = 12;

pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_MULTI: u16 = 2;
pub const NLM_F_ACK: u16 = 4;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;
const NLM_F_DUMP_INTR: u16 = 0x10;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const HDR: usize = 16;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Builds one or more netlink messages back to back.
#[derive(Default)]
pub struct MsgBuf {
    pub buf: Vec<u8>,
    start: usize,
    pub count: u32,
}

impl MsgBuf {
    pub fn new() -> MsgBuf {
        MsgBuf::default()
    }
    /// Start a message with its fixed, family specific header.
    #[inline]
    pub fn begin(&mut self, ty: u16, flags: u16, seq: u32, body: &[u8]) {
        self.start = self.buf.len();
        self.buf.extend_from_slice(&[0; 4]);
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&[0; 4]);
        self.buf.extend_from_slice(body);
        self.pad();
    }
    #[inline]
    fn pad(&mut self) {
        let n = align4(self.buf.len());
        self.buf.resize(n, 0);
    }
    #[inline]
    pub fn attr(&mut self, ty: u16, data: &[u8]) {
        self.buf.extend_from_slice(&((data.len() + 4) as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.pad();
    }
    #[inline]
    pub fn u32(&mut self, ty: u16, v: u32) {
        self.attr(ty, &v.to_ne_bytes());
    }
    pub fn str(&mut self, ty: u16, s: &str) {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.attr(ty, &v);
    }
    #[inline]
    pub fn ip(&mut self, ty: u16, a: IpAddr) {
        match a {
            IpAddr::V4(a) => self.attr(ty, &a.octets()),
            IpAddr::V6(a) => self.attr(ty, &a.octets()),
        }
    }
    /// struct rtvia
    pub fn via(&mut self, ty: u16, a: IpAddr) {
        let mut b = (af(a.is_ipv6()) as u16).to_ne_bytes().to_vec();
        match a {
            IpAddr::V4(a) => b.extend(a.octets()),
            IpAddr::V6(a) => b.extend(a.octets()),
        }
        self.attr(ty, &b);
    }
    pub fn nest(&mut self, ty: u16, f: impl FnOnce(&mut MsgBuf)) {
        let at = self.buf.len();
        self.attr(ty, &[]);
        f(self);
        let len = (self.buf.len() - at) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }
    #[inline]
    pub fn end(&mut self) {
        let len = (self.buf.len() - self.start) as u32;
        self.buf[self.start..self.start + 4].copy_from_slice(&len.to_ne_bytes());
        self.count += 1;
    }
    /// Ask for an acknowledgement of the last message even if it succeeds.
    pub fn ack_last(&mut self) {
        let f = &mut self.buf[self.start + 6];
        *f |= NLM_F_ACK as u8;
    }
}

/// One received message.
#[derive(Clone, Copy)]
pub struct Msg<'a> {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub body: &'a [u8],
}

pub fn rd16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |b| u16::from_ne_bytes(b.try_into().unwrap()))
}
pub fn rd32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap()))
}

pub struct Msgs<'a>(pub &'a [u8]);

impl<'a> Iterator for Msgs<'a> {
    type Item = Msg<'a>;
    fn next(&mut self) -> Option<Msg<'a>> {
        let b = self.0;
        if b.len() < HDR {
            return None;
        }
        let len = rd32(b, 0) as usize;
        if len < HDR || len > b.len() {
            return None;
        }
        self.0 = &b[align4(len).min(b.len())..];
        Some(Msg { ty: rd16(b, 4), flags: rd16(b, 6), seq: rd32(b, 8), pid: rd32(b, 12), body: &b[HDR..len] })
    }
}

/// Iterates over attributes; the nested and byte-order flags are stripped.
pub struct Attrs<'a>(&'a [u8]);

impl<'a> Attrs<'a> {
    pub fn new(b: &'a [u8]) -> Attrs<'a> {
        Attrs(b)
    }
    /// The attributes after a fixed header of `skip` bytes.
    pub fn after(b: &'a [u8], skip: usize) -> Attrs<'a> {
        Attrs(b.get(align4(skip)..).unwrap_or(&[]))
    }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let b = self.0;
        if b.len() < 4 {
            return None;
        }
        let len = rd16(b, 0) as usize;
        if len < 4 || len > b.len() {
            return None;
        }
        self.0 = &b[align4(len).min(b.len())..];
        Some((rd16(b, 2) & 0x3fff, &b[4..len]))
    }
}

pub fn get_ip(d: &[u8]) -> Option<IpAddr> {
    match d.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(d).unwrap()))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(d).unwrap()))),
        _ => None,
    }
}
pub fn get_str(d: &[u8]) -> String {
    let end = d.iter().position(|&c| c == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

pub fn af(v6: bool) -> u8 {
    if v6 { libc::AF_INET6 as u8 } else { libc::AF_INET as u8 }
}

pub struct NlSock {
    fd: OwnedFd,
    pub pid: u32,
    seq: u32,
    rbuf: Vec<u8>,
    /// Gets copies of accepted requests about routes and next hops.
    pub tap: Option<crate::fpm::Tap>,
}

impl AsFd for NlSock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl NlSock {
    /// `buf`: socket buffer size in both directions.
    pub fn open(groups: &[u32], buf: usize) -> io::Result<NlSock> {
        NlSock::open_protocol(None, groups, buf)
    }

    fn open_protocol(protocol: Option<sock::Protocol>, groups: &[u32], buf: usize) -> io::Result<NlSock> {
        let fd = sock::socket_with(AddressFamily::NETLINK, SocketType::RAW, SocketFlags::CLOEXEC, protocol)?;
        sock::bind(&fd, &SocketAddrNetlink::new(0, 0))?;
        let pid = SocketAddrNetlink::try_from(sock::getsockname(&fd)?)?.pid();
        let s = NlSock { fd, pid, seq: 0, rbuf: vec![0; 64 * 1024], tap: None };
        for (force, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
            if s.opt(libc::SOL_SOCKET, force, buf as i32).is_err() {
                s.opt(libc::SOL_SOCKET, plain, buf as i32)?;
            }
        }
        // Since Linux 4.3 and 4.20.
        let _ = s.opt(SOL_NETLINK, NETLINK_CAP_ACK, 1);
        let _ = s.opt(SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1);
        for g in groups {
            match s.join(*g) {
                // Such a kernel has no next hop objects.
                Err(_) if *g == RTNLGRP_NEXTHOP => {}
                r => r?,
            }
        }
        Ok(s)
    }

    /// One that another process has given to us, with its groups, its filter and what has
    /// arrived. Nothing is done with it.
    pub fn from_fd(fd: OwnedFd) -> io::Result<NlSock> {
        let pid = SocketAddrNetlink::try_from(sock::getsockname(&fd)?)?.pid();
        Ok(NlSock { fd, pid, seq: 0, rbuf: vec![0; 64 * 1024], tap: None })
    }

    fn opt(&self, level: i32, name: i32, v: i32) -> io::Result<()> {
        sys::setopt(&self.fd, level, name, &v)
    }

    pub fn join(&self, group: u32) -> io::Result<()> {
        self.opt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, group as i32)
    }

    /// Get error texts from the kernel with [`NlSock::request`].
    pub fn ext_ack(&self) {
        let _ = self.opt(SOL_NETLINK, NETLINK_EXT_ACK, 1);
    }

    /// Have the kernel drop route messages caused by socket `pid`, so that our
    /// own bulk downloads do not come back to us.
    pub fn ignore_routes_of(&self, pid: u32) -> io::Result<()> {
        let op = |code: u32, jt: u8, jf: u8, k: u32| SockFilter::new(code as u16, jt, jf, k);
        let ld = libc::BPF_LD | libc::BPF_ABS;
        let jeq = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        // Loads are big-endian, netlink headers are in host order.
        let prog = [
            op(ld | libc::BPF_H, 0, 0, 4),
            op(jeq, 1, 0, u16::to_be(libc::RTM_NEWROUTE) as u32),
            op(jeq, 0, 3, u16::to_be(libc::RTM_DELROUTE) as u32),
            op(ld | libc::BPF_W, 0, 0, 12),
            op(jeq, 0, 1, pid.to_be()),
            op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
            op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX),
        ];
        SockRef::from(&self.fd).attach_filter(&prog)
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// The kernel handles all messages before this returns.
    pub fn send(&self, b: &[u8]) -> io::Result<()> {
        loop {
            match sock::send(&self.fd, b, SendFlags::empty()) {
                Ok(_) => return Ok(()),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Send messages with sequence number 0, whose outcome does not matter.
    pub fn send_and_forget(&self, b: &[u8]) {
        let _ = self.send(b);
    }

    /// `Ok(None)`: nothing to read (only if `!wait`).
    pub fn recv(&mut self, wait: bool) -> io::Result<Option<&[u8]>> {
        let flags = RecvFlags::TRUNC | if wait { RecvFlags::empty() } else { RecvFlags::DONTWAIT };
        loop {
            // With `TRUNC` the second number is the whole length.
            match sock::recv(&self.fd, &mut self.rbuf[..], flags) {
                Ok((_, n)) if n > self.rbuf.len() => {
                    // Too big for us: the message is lost, which the caller handles like an overrun.
                    self.rbuf.resize(n, 0);
                    return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
                }
                Ok((_, n)) => return Ok(Some(&self.rbuf[..n])),
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::AGAIN) => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    /// Send one message built by `f` and wait for the verdict.
    pub fn request(&mut self, ty: u16, flags: u16, body: &[u8], f: impl FnOnce(&mut MsgBuf)) -> Result<(), NlError> {
        let seq = self.next_seq();
        let mut m = MsgBuf::new();
        m.begin(ty, flags | NLM_F_ACK, seq, body);
        f(&mut m);
        m.end();
        self.send(&m.buf)?;
        loop {
            let b = self.recv(true)?.unwrap_or(&[]);
            for r in Msgs(b) {
                if r.ty == NLMSG_ERROR && r.seq == seq {
                    return match error_of(&r) {
                        0 => {
                            let wanted = [libc::RTM_NEWROUTE, libc::RTM_DELROUTE, RTM_NEWNEXTHOP, RTM_DELNEXTHOP].contains(&ty);
                            if let Some(t) = self.tap.as_ref().filter(|_| wanted) {
                                t.push(m.buf);
                            }
                            Ok(())
                        }
                        e => Err(NlError { errno: e, text: error_text(&r) }),
                    };
                }
            }
        }
    }

    /// Ask for one object.
    pub fn get(&mut self, ty: u16, body: &[u8], mut each: impl FnMut(Msg)) -> io::Result<()> {
        let seq = self.next_seq();
        let mut m = MsgBuf::new();
        m.begin(ty, NLM_F_ACK, seq, body);
        m.end();
        self.send(&m.buf)?;
        loop {
            let b = self.recv(true)?.unwrap_or(&[]);
            for r in Msgs(b).filter(|r| r.seq == seq) {
                match (r.ty, error_of(&r)) {
                    (NLMSG_ERROR, 0) => return Ok(()),
                    (NLMSG_ERROR, e) => return Err(io::Error::from_raw_os_error(e)),
                    _ => each(r),
                }
            }
        }
    }

    /// Run a dump, calling `each` for every object. If the kernel's tables
    /// changed underneath, some objects may be missing: `Ok(false)`.
    pub fn dump(&mut self, ty: u16, body: &[u8], attrs: impl FnOnce(&mut MsgBuf), mut each: impl FnMut(Msg)) -> io::Result<bool> {
        let seq = self.next_seq();
        let mut m = MsgBuf::new();
        m.begin(ty, NLM_F_DUMP, seq, body);
        attrs(&mut m);
        m.end();
        self.send(&m.buf)?;
        let mut consistent = true;
        loop {
            let b = self.recv(true)?.unwrap_or(&[]);
            for r in Msgs(b) {
                if r.seq != seq {
                    continue;
                }
                consistent &= r.flags & NLM_F_DUMP_INTR == 0;
                match r.ty {
                    NLMSG_DONE => {
                        // Carries the error of a dump that failed on the way.
                        let e = -(rd32(r.body, 0) as i32);
                        return if e > 0 { Err(io::Error::from_raw_os_error(e)) } else { Ok(consistent) };
                    }
                    NLMSG_ERROR => return Err(io::Error::from_raw_os_error(error_of(&r))),
                    _ => each(r),
                }
            }
        }
    }
}

/// The positive errno in an NLMSG_ERROR message, 0 for an acknowledgement.
pub fn error_of(m: &Msg) -> i32 {
    -(rd32(m.body, 0) as i32)
}

pub fn is_error(m: &Msg) -> bool {
    m.ty == NLMSG_ERROR
}

fn error_text(m: &Msg) -> String {
    if m.flags & NLM_F_ACK_TLVS == 0 {
        return String::new();
    }
    // Error code, then the offending message: only its header if capped.
    let skip = if m.flags & NLM_F_CAPPED != 0 { HDR } else { rd32(m.body, 4) as usize };
    Attrs::after(m.body, 4 + skip).find(|a| a.0 == 1).map_or(String::new(), |a| get_str(a.1))
}

#[derive(Debug, Clone)]
pub struct NlError {
    pub errno: i32,
    pub text: String,
}

impl std::fmt::Display for NlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let e = io::Error::from_raw_os_error(self.errno);
        if self.text.is_empty() { write!(f, "{e}") } else { write!(f, "{} ({e})", self.text) }
    }
}
impl From<io::Error> for NlError {
    fn from(e: io::Error) -> NlError {
        NlError { errno: e.raw_os_error().unwrap_or(libc::EIO), text: String::new() }
    }
}

/// MPLS label stack entries; the last one carries the bottom of stack bit.
pub fn label_bytes(l: &[u32]) -> Vec<u8> {
    let last = l.len().wrapping_sub(1);
    l.iter().enumerate().flat_map(|(i, l)| (l << 12 | ((i == last) as u32) << 8).to_be_bytes()).collect()
}

/// Lightweight tunnel attributes of a route or next hop.
pub fn put_encap(m: &mut MsgBuf, type_attr: u16, attr: u16, e: &Encap) {
    match e {
        // VXLAN is done by the interface, not by the route.
        Encap::None | Encap::Vxlan { .. } => {}
        Encap::Mpls(l) => {
            m.attr(type_attr, &1u16.to_ne_bytes());
            m.nest(attr | NLA_F_NESTED, |m| m.attr(1, &label_bytes(l.as_slice())));
        }
        Encap::Srv6(s) => {
            // int mode (1: encapsulate, 3: with a reduced header), then struct ipv6_sr_hdr
            let mut b = if s.is_reduced() { 3i32 } else { 1 }.to_ne_bytes().to_vec();
            let s = s.as_slice();
            let n = s.len() as u8;
            b.extend([0, 2 * n, 4, n - 1, n - 1, 0, 0, 0]);
            s.iter().rev().for_each(|a| b.extend(a.octets()));
            m.attr(type_attr, &5u16.to_ne_bytes());
            m.nest(attr | NLA_F_NESTED, |m| m.attr(1, &b));
        }
    }
}

/// For a next hop on a VXLAN device that serves many networks: which one, and where to.
pub fn put_vxlan_encap(m: &mut MsgBuf, type_attr: u16, attr: u16, vni: u32, vtep: IpAddr) {
    // LWTUNNEL_ENCAP_IP, LWTUNNEL_ENCAP_IP6; the attributes have the same numbers.
    m.attr(type_attr, &if vtep.is_ipv4() { 2u16 } else { 4 }.to_ne_bytes());
    m.nest(attr | NLA_F_NESTED, |m| {
        m.attr(1, &(vni as u64).to_be_bytes());
        m.ip(2, vtep);
    });
}

pub fn label_msg(proto: u8) -> [u8; 12] {
    [AF_MPLS, 20, 0, 0, libc::RT_TABLE_MAIN, proto, 0, libc::RTN_UNICAST, 0, 0, 0, 0]
}

/// What the kernel does with packets for a local segment. VRFs are given by table.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Seg6Action {
    End,
    /// Interface 0: left to the kernel.
    EndX(Ipv6Addr, u32),
    /// `true`: the table belongs to a VRF.
    EndDt6(u32, bool),
    EndDt4(u32),
    EndDt46(u32),
}

impl std::fmt::Display for Seg6Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Seg6Action::End => write!(f, "End"),
            Seg6Action::EndX(g, _) => write!(f, "End.X {g}"),
            Seg6Action::EndDt6(t, _) => write!(f, "End.DT6 table {t}"),
            Seg6Action::EndDt4(t) => write!(f, "End.DT4 table {t}"),
            Seg6Action::EndDt46(t) => write!(f, "End.DT46 table {t}"),
        }
    }
}

pub const SEG6_LOCAL_FLAVORS: u16 = 11;

/// `next_csid`: for micro-segments, the bits of the block and those to shift out.
pub fn put_seg6_local(m: &mut MsgBuf, a: &Seg6Action, next_csid: Option<(u8, u8)>, psp: bool) {
    const TABLE: u16 = 3;
    const NH6: u16 = 5;
    const OIF: u16 = 7;
    const VRFTABLE: u16 = 9;
    m.attr(RTA_ENCAP_TYPE, &7u16.to_ne_bytes()); // LWTUNNEL_ENCAP_SEG6_LOCAL
    m.nest(RTA_ENCAP | NLA_F_NESTED, |m| {
        let code = match a {
            Seg6Action::End => 1,
            Seg6Action::EndX(..) => 2,
            Seg6Action::EndDt6(..) => 7,
            Seg6Action::EndDt4(_) => 8,
            Seg6Action::EndDt46(_) => 16,
        };
        m.u32(1, code);
        match *a {
            Seg6Action::End => {}
            Seg6Action::EndX(g, i) => {
                m.ip(NH6, g.into());
                if i != 0 {
                    m.u32(OIF, i);
                }
            }
            Seg6Action::EndDt6(t, false) => m.u32(TABLE, t),
            Seg6Action::EndDt6(t, true) | Seg6Action::EndDt4(t) | Seg6Action::EndDt46(t) => m.u32(VRFTABLE, t),
        }
        if next_csid.is_some() || psp {
            m.nest(SEG6_LOCAL_FLAVORS | NLA_F_NESTED, |m| {
                m.u32(1, (next_csid.is_some() as u32) << 4 | (psp as u32) << 1);
                if let Some((block, node)) = next_csid {
                    m.attr(2, &[block]);
                    m.attr(3, &[node]);
                }
            });
        }
    });
}

/// Set the source address of packets that get a segment list.
pub fn set_seg6_source(a: Ipv6Addr) -> Result<(), NlError> {
    let mut s = NlSock::open_protocol(Some(sock::netlink::GENERIC), &[], 1 << 16)?;
    // struct genlmsghdr { u8 cmd; u8 version; u16 }. First ask for the number of
    // the family: CTRL_CMD_GETFAMILY.
    let mut m = MsgBuf::new();
    m.begin(16, 0, 1, &[3, 1, 0, 0]);
    m.str(2, "SEG6");
    m.end();
    s.send(&m.buf)?;
    let mut family = 0;
    for r in Msgs(s.recv(true)?.unwrap_or(&[])).filter(|r| r.ty == 16) {
        family = Attrs::after(r.body, 4).find(|a| a.0 == 1).map_or(0, |a| rd16(a.1, 0));
    }
    if family == 0 {
        return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP).into());
    }
    s.request(family, 0, &[3, 1, 0, 0], |m| m.ip(1, a.into())) // SEG6_CMD_SET_TUNSRC
}

/// Start a route for an incoming MPLS label.
pub fn begin_label(m: &mut MsgBuf, seq: u32, add: bool, label: u32, proto: u8) {
    let b = label_msg(proto);
    let (ty, flags) = if add { (libc::RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE) } else { (libc::RTM_DELROUTE, 0) };
    m.begin(ty, flags, seq, &b);
    m.attr(libc::RTA_DST, &label_bytes(&[label]));
}

const NTF_SELF: u8 = 0x02;
const NTF_MASTER: u8 = 0x04;
const NTF_STICKY: u8 = 0x40;
pub const NTF_EXT_LEARNED: u8 = 0x10;
pub const NTF_ROUTER: u8 = 0x80;

/// struct ndmsg
pub fn ndmsg(family: u8, ifindex: u32, state: u16, flags: u8) -> [u8; 12] {
    let (i, s) = (ifindex.to_ne_bytes(), state.to_ne_bytes());
    [family, 0, 0, 0, i[0], i[1], i[2], i[3], s[0], s[1], flags, 0]
}

/// Set or delete an IP neighbor learned from the control plane.
pub fn put_neigh(m: &mut MsgBuf, seq: u32, add: bool, ifindex: u32, ip: IpAddr, mac: Mac, router: bool) {
    let flags = NTF_EXT_LEARNED | if router { NTF_ROUTER } else { 0 };
    let (ty, f) = if add { (libc::RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE) } else { (libc::RTM_DELNEIGH, 0) };
    m.begin(ty, f, seq, &ndmsg(af(ip.is_ipv6()), ifindex, libc::NUD_NOARP, flags));
    m.ip(libc::NDA_DST, ip);
    if add {
        m.attr(libc::NDA_LLADDR, &mac);
    }
    m.end();
}

/// Have the kernel ask for a neighbor that it does not know, as if there were a packet for it.
pub fn seek_neigh(m: &mut MsgBuf, seq: u32, ifindex: u32, ip: IpAddr) {
    const NTF_USE: u8 = 0x01;
    m.begin(libc::RTM_NEWNEIGH, NLM_F_CREATE, seq, &ndmsg(af(ip.is_ipv6()), ifindex, 0, NTF_USE));
    m.ip(libc::NDA_DST, ip);
    m.end();
}

/// A neighbor that the kernel looks after like one it has found itself. One that is not
/// `fresh` is only added if there is none yet.
pub fn put_ordinary_neigh(m: &mut MsgBuf, seq: u32, ifindex: u32, ip: IpAddr, mac: Mac, router: bool, fresh: bool) {
    let (state, f) = if fresh { (libc::NUD_REACHABLE, NLM_F_REPLACE) } else { (libc::NUD_STALE, NLM_F_EXCL) };
    m.begin(libc::RTM_NEWNEIGH, NLM_F_CREATE | f, seq, &ndmsg(af(ip.is_ipv6()), ifindex, state, if router { NTF_ROUTER } else { 0 }));
    m.ip(libc::NDA_DST, ip);
    m.attr(libc::NDA_LLADDR, &mac);
    m.end();
}

/// Hand a neighbor back to the kernel, which checks it at its next use, or right now.
pub fn hand_over_neigh(m: &mut MsgBuf, seq: u32, ifindex: u32, ip: IpAddr, mac: Mac, now: bool) {
    let state = if now { libc::NUD_PROBE } else { libc::NUD_STALE };
    m.begin(libc::RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, seq, &ndmsg(af(ip.is_ipv6()), ifindex, state, 0));
    m.ip(libc::NDA_DST, ip);
    m.attr(libc::NDA_LLADDR, &mac);
    m.end();
}

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FdbDest {
    /// Behind a tunnel.
    Vtep(IpAddr),
    /// Id of a next hop group for bridges.
    Group(u32),
    /// On the port itself. The kernel tells when the host is heard there.
    Local,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fdb {
    pub port: u32,
    pub mac: Mac,
    /// 0 if the bridge does not separate VLANs.
    pub vlan: u16,
    /// For a tunnel device that serves many networks; otherwise 0.
    pub vni: u32,
    pub sticky: bool,
    pub to: FdbDest,
}

/// Where a MAC address is set or deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdbIn {
    /// In the bridge and, for tunnels, in the device itself.
    Both,
    Bridge,
    Tunnel,
}

/// Set or delete a MAC address for a bridge port. One that is behind a group has to be
/// set in the bridge and in the tunnel separately: newer kernels (7.0) want the latter to be
/// static, while a static one in the bridge would stay when the host has moved here.
pub fn put_fdb(m: &mut MsgBuf, seq: u32, add: bool, e: &Fdb, place: FdbIn) {
    let local = e.to == FdbDest::Local;
    let group = matches!(e.to, FdbDest::Group(_));
    debug_assert!(!(add && group && place == FdbIn::Both));
    let state = libc::NUD_REACHABLE | if e.sticky || local || group && place == FdbIn::Tunnel { libc::NUD_NOARP } else { 0 };
    let (ty, f) = if add { (libc::RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE) } else { (libc::RTM_DELNEIGH, 0) };
    // The kernel only reports activity for entries that are not marked as learned
    // elsewhere.
    let mut flags = match place {
        _ if local => 0,
        FdbIn::Bridge => NTF_EXT_LEARNED,
        _ => NTF_EXT_LEARNED | NTF_SELF,
    };
    if place != FdbIn::Tunnel {
        flags |= NTF_MASTER;
    }
    if e.sticky {
        flags |= NTF_STICKY;
    }
    m.begin(ty, f, seq, &ndmsg(libc::AF_BRIDGE as u8, e.port, state, flags));
    m.attr(libc::NDA_LLADDR, &e.mac);
    match e.to {
        _ if place == FdbIn::Bridge && !local => {}
        FdbDest::Vtep(a) => m.ip(libc::NDA_DST, a),
        FdbDest::Group(id) => m.u32(NDA_NH_ID, id),
        FdbDest::Local if add => m.nest(NDA_FDB_EXT_ATTRS | NLA_F_NESTED, |m| m.attr(NFEA_ACTIVITY_NOTIFY, &[3])),
        FdbDest::Local => {}
    }
    if e.vlan != 0 {
        m.attr(libc::NDA_VLAN, &e.vlan.to_ne_bytes());
    }
    if e.vni != 0 && place != FdbIn::Bridge {
        m.u32(NDA_SRC_VNI, e.vni);
    }
    m.end();
}

/// A MAC address that ages like one that the bridge has learned, also if it was another kind
/// of entry before.
pub fn put_ordinary_fdb(m: &mut MsgBuf, seq: u32, port: u32, mac: Mac, vlan: u16) {
    m.begin(libc::RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, seq, &ndmsg(libc::AF_BRIDGE as u8, port, libc::NUD_REACHABLE, NTF_MASTER));
    m.attr(libc::NDA_LLADDR, &mac);
    m.nest(NDA_FDB_EXT_ATTRS | NLA_F_NESTED, |m| m.attr(NFEA_ACTIVITY_NOTIFY, &[0]));
    if vlan != 0 {
        m.attr(libc::NDA_VLAN, &vlan.to_ne_bytes());
    }
    m.end();
}

/// A MAC address of this host itself, besides that of the bridge.
pub fn put_own_fdb(m: &mut MsgBuf, seq: u32, add: bool, bridge: u32, mac: Mac, vlan: u16) {
    let (ty, f) = if add { (libc::RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE) } else { (libc::RTM_DELNEIGH, 0) };
    m.begin(ty, f, seq, &ndmsg(libc::AF_BRIDGE as u8, bridge, libc::NUD_PERMANENT, NTF_SELF));
    m.attr(libc::NDA_LLADDR, &mac);
    if vlan != 0 {
        m.attr(libc::NDA_VLAN, &vlan.to_ne_bytes());
    }
    m.end();
}

/// Make a next hop group resilient. The times are in seconds here and in hundredths there.
pub fn put_resilience(m: &mut MsgBuf, buckets: u16, idle: u32, unbalanced: u32) {
    m.attr(NHA_GROUP_TYPE, &1u16.to_ne_bytes());
    m.nest(NHA_RES_GROUP | NLA_F_NESTED, |m| {
        m.attr(1, &buckets.to_ne_bytes());
        m.u32(2, idle.saturating_mul(100));
        m.u32(3, unbalanced.saturating_mul(100));
    });
}

/// Add or remove a tunnel endpoint for broadcast, unknown and multicast frames.
pub fn put_flood(m: &mut MsgBuf, seq: u32, add: bool, vxlan: u32, vni: u32, vtep: IpAddr) {
    let (ty, f) = if add { (libc::RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_APPEND) } else { (libc::RTM_DELNEIGH, 0) };
    m.begin(ty, f, seq, &ndmsg(libc::AF_BRIDGE as u8, vxlan, libc::NUD_NOARP | libc::NUD_PERMANENT, NTF_SELF));
    m.attr(libc::NDA_LLADDR, &[0; 6]);
    m.ip(libc::NDA_DST, vtep);
    if vni != 0 {
        m.u32(NDA_SRC_VNI, vni);
    }
    m.end();
}

/// A next hop object for bridges: a tunnel endpoint.
pub fn put_bridge_nexthop(m: &mut MsgBuf, seq: u32, id: u32, vtep: IpAddr) {
    m.begin(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_REPLACE, seq, &nhmsg(af(vtep.is_ipv6()), crate::rib::RTPROT_ZEBRA, 0));
    m.u32(NHA_ID, id);
    m.attr(NHA_FDB, &[]);
    m.ip(NHA_GATEWAY, vtep);
    m.end();
}

pub fn put_bridge_group(m: &mut MsgBuf, seq: u32, id: u32, members: &[u32]) {
    let g: Vec<u8> = members.iter().flat_map(|i| [i.to_ne_bytes(), [0; 4]].concat()).collect();
    m.begin(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_REPLACE, seq, &nhmsg(0, crate::rib::RTPROT_ZEBRA, 0));
    m.u32(NHA_ID, id);
    m.attr(NHA_FDB, &[]);
    m.attr(NHA_GROUP, &g);
    m.end();
}

/// struct rtmsg
pub fn rtmsg(v6: bool, dst_len: u8, table: u32, proto: u8, scope: u8, ty: u8, flags: u32) -> [u8; 12] {
    let t = if table < 256 { table as u8 } else { libc::RT_TABLE_COMPAT };
    let f = flags.to_ne_bytes();
    [af(v6), dst_len, 0, 0, t, proto, scope, ty, f[0], f[1], f[2], f[3]]
}

/// struct ifinfomsg
pub fn ifinfomsg(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut b = [0; 16];
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

/// struct ifaddrmsg
pub fn ifaddrmsg(v6: bool, len: u8, index: u32) -> [u8; 8] {
    let i = index.to_ne_bytes();
    [af(v6), len, 0, 0, i[0], i[1], i[2], i[3]]
}

/// struct nhmsg
pub fn nhmsg(family: u8, proto: u8, flags: u32) -> [u8; 8] {
    let f = flags.to_ne_bytes();
    [family, 0, proto, 0, f[0], f[1], f[2], f[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse() {
        let mut m = MsgBuf::new();
        for i in 0..2 {
            m.begin(24, 0, i, &rtmsg(false, 24, 1000, 186, 0, 1, 0));
            m.attr(1, &[10, 0, 0, i as u8]);
            m.nest(9, |m| m.attr(5, b"abc"));
            m.end();
        }
        m.ack_last();
        let v: Vec<Msg> = Msgs(&m.buf).collect();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].flags, v[1].flags), (1, 5));
        let a: Vec<_> = Attrs::after(v[1].body, 12).collect();
        assert_eq!(a[0], (1, &[10, 0, 0, 1][..]));
        assert_eq!(Attrs::new(a[1].1).next(), Some((5, &b"abc"[..])));
    }

    #[test]
    fn garbage_ends_iteration() {
        assert_eq!(Msgs(&[1, 0, 0]).count(), 0);
        assert_eq!(Msgs(&[0xff; 32]).count(), 0);
        assert_eq!(Attrs::new(&[9, 0, 1, 0, 1]).count(), 0);
        assert_eq!(Attrs::new(&[0, 0, 1, 0]).count(), 0);
    }
}
