//! Minimal rtnetlink: sockets, message building and attribute parsing.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// Not (all) in the libc crate.
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;
pub const NHA_ID: u16 = 1;
pub const NHA_GROUP: u16 = 2;
pub const NHA_BLACKHOLE: u16 = 4;
pub const NHA_OIF: u16 = 5;
pub const NHA_GATEWAY: u16 = 6;
pub const RTA_VIA: u16 = 18;
pub const RTA_NH_ID: u16 = 30;
pub const RTNH_F_ONLINK: u32 = 4;
pub const RTM_F_CLONED: u32 = 0x200;

pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub const RTNLGRP_IPV6_ROUTE: u32 = 11;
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
}

fn check(r: isize) -> io::Result<usize> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

impl NlSock {
    /// `buf`: socket buffer size in both directions.
    pub fn open(groups: &[u32], buf: usize) -> io::Result<NlSock> {
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
            check(fd as isize)?;
            let fd = OwnedFd::from_raw_fd(fd);
            let raw = fd.as_raw_fd();
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            sa.nl_family = libc::AF_NETLINK as u16;
            let mut len = std::mem::size_of_val(&sa) as u32;
            check(libc::bind(raw, &sa as *const _ as *const _, len) as isize)?;
            check(libc::getsockname(raw, &mut sa as *mut _ as *mut _, &mut len) as isize)?;
            let s = NlSock { fd, pid: sa.nl_pid, seq: 0, rbuf: vec![0; 64 * 1024] };
            for (force, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
                if s.opt(libc::SOL_SOCKET, force, buf as i32).is_err() {
                    s.opt(libc::SOL_SOCKET, plain, buf as i32)?;
                }
            }
            s.opt(SOL_NETLINK, NETLINK_CAP_ACK, 1)?;
            let _ = s.opt(SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1);
            for g in groups {
                s.opt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, *g as i32)?;
            }
            Ok(s)
        }
    }

    fn opt(&self, level: i32, name: i32, v: i32) -> io::Result<()> {
        let r = unsafe { libc::setsockopt(self.fd.as_raw_fd(), level, name, &v as *const _ as *const _, 4) };
        check(r as isize).map(drop)
    }

    /// Get error texts from the kernel with [`NlSock::request`].
    pub fn ext_ack(&self) {
        let _ = self.opt(SOL_NETLINK, NETLINK_EXT_ACK, 1);
    }

    /// Have the kernel drop route messages caused by socket `pid`, so that our
    /// own bulk downloads do not come back to us.
    pub fn ignore_routes_of(&self, pid: u32) -> io::Result<()> {
        let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter { code: code as u16, jt, jf, k };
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
        let f = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut _ };
        let r = unsafe {
            libc::setsockopt(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER,
                &f as *const _ as *const _, std::mem::size_of_val(&f) as u32)
        };
        check(r as isize).map(drop)
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// The kernel handles all messages before this returns.
    pub fn send(&self, b: &[u8]) -> io::Result<()> {
        loop {
            match check(unsafe { libc::send(self.raw(), b.as_ptr() as *const _, b.len(), 0) }) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// `Ok(None)`: nothing to read (only if `!wait`).
    pub fn recv(&mut self, wait: bool) -> io::Result<Option<&[u8]>> {
        let flags = libc::MSG_TRUNC | if wait { 0 } else { libc::MSG_DONTWAIT };
        loop {
            let r = check(unsafe { libc::recv(self.raw(), self.rbuf.as_mut_ptr() as *mut _, self.rbuf.len(), flags) });
            match r {
                Ok(n) if n > self.rbuf.len() => {
                    // Too big for us: the message is lost, which the caller handles like an overrun.
                    self.rbuf.resize(n, 0);
                    return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
                }
                Ok(n) => return Ok(Some(&self.rbuf[..n])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e),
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
                        0 => Ok(()),
                        e => Err(NlError { errno: e, text: error_text(&r) }),
                    };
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
