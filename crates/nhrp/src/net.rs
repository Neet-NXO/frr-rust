//! What the protocol needs from Linux: packets to and from other ends of a multipoint
//! tunnel, the neighbor table, tunnel parameters, and packets logged by netfilter.

use crate::engine::Gre;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

fn check(r: i32) -> io::Result<i32> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn socket(family: i32, ty: i32, proto: i32, addr: &impl Sized) -> io::Result<OwnedFd> {
    // SAFETY: the address is a C structure of the family.
    unsafe {
        let fd = OwnedFd::from_raw_fd(check(libc::socket(family, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto))?);
        check(libc::bind(fd.as_raw_fd(), (addr as *const _ as *const libc::c_void).cast(), std::mem::size_of_val(addr) as u32))?;
        Ok(fd)
    }
}

fn receive(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n >= 0 {
        return Ok(Some(n as usize));
    }
    let e = io::Error::last_os_error();
    if proto_rt::sock::would_block(&e) { Ok(None) } else { Err(e) }
}

/// Packets with the outer address in place of a MAC address.
pub struct Tunnels(OwnedFd);

impl Tunnels {
    pub fn new() -> io::Result<Tunnels> {
        let mut a: libc::sockaddr_ll = unsafe { zeroed() };
        a.sll_family = libc::AF_PACKET as u16;
        a.sll_protocol = crate::packet::ETHERTYPE.to_be();
        socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0, &a).map(Tunnels)
    }
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    pub fn send(&self, ifindex: u32, to: IpAddr, ethertype: u16, data: &[u8]) -> io::Result<()> {
        let IpAddr::V4(to) = to else { return Err(io::ErrorKind::Unsupported.into()) };
        unsafe {
            let mut a: libc::sockaddr_ll = zeroed();
            a.sll_family = libc::AF_PACKET as u16;
            a.sll_protocol = ethertype.to_be();
            a.sll_ifindex = ifindex as i32;
            a.sll_halen = 4;
            a.sll_addr[..4].copy_from_slice(&to.octets());
            let r = libc::sendto(self.fd(), data.as_ptr().cast(), data.len(), 0, (&raw const a).cast(), size_of::<libc::sockaddr_ll>() as u32);
            check(r as i32).map(drop)
        }
    }
    /// Length, interface and outer source of a packet.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, u32, Option<IpAddr>)>> {
        unsafe {
            let mut a: libc::sockaddr_ll = zeroed();
            let mut n = size_of::<libc::sockaddr_ll>() as u32;
            let r = libc::recvfrom(self.fd(), buf.as_mut_ptr().cast(), buf.len(), 0, (&raw mut a).cast(), &mut n);
            if r < 0 {
                let e = io::Error::last_os_error();
                return if proto_rt::sock::would_block(&e) { Ok(None) } else { Err(e) };
            }
            let from: [u8; 4] = a.sll_addr[..4].try_into().unwrap_or_default();
            let from = (a.sll_halen == 4 && from != [0; 4]).then(|| Ipv4Addr::from(from).into());
            Ok(Some((r as usize, a.sll_ifindex as u32, from)))
        }
    }
}

const REQUEST: u16 = libc::NLM_F_REQUEST as u16;
const ACK: u16 = libc::NLM_F_ACK as u16;

fn align(n: usize) -> usize {
    (n + 3) & !3
}

fn attr(o: &mut Vec<u8>, ty: u16, data: &[u8]) {
    o.extend(((data.len() + 4) as u16).to_ne_bytes());
    o.extend(ty.to_ne_bytes());
    o.extend(data);
    o.resize(align(o.len()), 0);
}

fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = vec![];
    while b.len() >= 4 {
        let n = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let Some(d) = b.get(4..n) else { break };
        // Without the flags for nesting and byte order.
        v.push((u16::from_ne_bytes([b[2], b[3]]) & 0x3fff, d));
        b = b.get(align(n)..).unwrap_or_default();
    }
    v
}

fn find<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|a| a.0 == ty).map(|a| a.1)
}

fn message(ty: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut o = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
    o.extend(ty.to_ne_bytes());
    o.extend((flags | REQUEST).to_ne_bytes());
    o.extend([0; 8]);
    o.extend(body);
    o
}

/// Type, sender and body of the messages in a datagram.
fn messages(mut b: &[u8]) -> Vec<(u16, u32, &[u8])> {
    let mut v = vec![];
    while b.len() >= 16 {
        let u = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let n = u(0) as usize;
        let Some(d) = b.get(16..n) else { break };
        v.push((u16::from_ne_bytes([b[4], b[5]]), u(12), d));
        b = b.get(align(n)..).unwrap_or_default();
    }
    v
}

pub struct Netlink(OwnedFd);

impl Netlink {
    /// `groups`: as bits.
    fn new(proto: i32, groups: u32) -> io::Result<Netlink> {
        let mut a: libc::sockaddr_nl = unsafe { zeroed() };
        a.nl_family = libc::AF_NETLINK as u16;
        a.nl_groups = groups;
        socket(libc::AF_NETLINK, libc::SOCK_RAW, proto, &a).map(Netlink)
    }
    /// For requests.
    pub fn route() -> io::Result<Netlink> {
        let s = Netlink::new(libc::NETLINK_ROUTE, 0)?;
        // The kernel answers before `send` returns.
        Ok(s)
    }
    /// Reports on neighbors.
    pub fn neighbors() -> io::Result<Netlink> {
        Netlink::new(libc::NETLINK_ROUTE, 1 << (libc::RTNLGRP_NEIGH - 1))
    }
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    /// The kernel's name for this socket.
    pub fn port(&self) -> u32 {
        unsafe {
            let mut a: libc::sockaddr_nl = zeroed();
            let mut n = size_of::<libc::sockaddr_nl>() as u32;
            libc::getsockname(self.fd(), (&raw mut a).cast(), &mut n);
            a.nl_pid
        }
    }

    fn ask(&self, m: &[u8]) -> io::Result<Vec<u8>> {
        check(unsafe { libc::send(self.fd(), m.as_ptr().cast(), m.len(), 0) } as i32)?;
        let mut buf = vec![0; 32768];
        let n = receive(&self.0, &mut buf)?.ok_or(io::ErrorKind::WouldBlock)?;
        buf.truncate(n);
        if let Some((_, _, d)) = messages(&buf).into_iter().find(|m| m.0 == libc::NLMSG_ERROR as u16) {
            let e = i32::from_ne_bytes(d.get(..4).and_then(|d| d.try_into().ok()).unwrap_or_default());
            if e != 0 {
                return Err(io::Error::from_raw_os_error(-e));
            }
        }
        Ok(buf)
    }

    /// Kind and parameters of a tunnel, as they are.
    fn link(&self, ifindex: u32) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
        let b = self.ask(&message(libc::RTM_GETLINK, 0, &ifinfo(ifindex, 0, 0)))?;
        let m = messages(&b);
        let Some(info) = m.first().and_then(|m| find(&attrs(m.2.get(16..)?), libc::IFLA_LINKINFO)) else { return Ok(None) };
        let info = attrs(info);
        Ok(find(&info, IFLA_INFO_KIND).zip(find(&info, IFLA_INFO_DATA)).map(|(k, d)| (k.to_vec(), d.to_vec())))
    }

    /// `None`: this is not GRE over IPv4.
    pub fn gre(&self, ifindex: u32) -> io::Result<Option<Gre>> {
        let Some((kind, data)) = self.link(ifindex)? else { return Ok(None) };
        if kind.split(|b| *b == 0).next() != Some(b"gre") {
            return Ok(None);
        }
        let a = attrs(&data);
        let four = |t| find(&a, t).and_then(|d| <[u8; 4]>::try_from(d).ok()).unwrap_or_default();
        let local = Ipv4Addr::from(four(IFLA_GRE_LOCAL));
        Ok(Some(Gre { link: u32::from_ne_bytes(four(IFLA_GRE_LINK)), local: (!local.is_unspecified()).then_some(local) }))
    }

    /// Bind a tunnel to another interface and leave the rest as it is.
    pub fn set_link(&self, ifindex: u32, link: u32) -> io::Result<()> {
        let (kind, data) = self.link(ifindex)?.ok_or(io::ErrorKind::Unsupported)?;
        let mut new = vec![];
        attr(&mut new, IFLA_GRE_LINK, &link.to_ne_bytes());
        attrs(&data).iter().filter(|a| a.0 != IFLA_GRE_LINK).for_each(|a| attr(&mut new, a.0, a.1));
        let mut info = vec![];
        attr(&mut info, IFLA_INFO_KIND, &kind);
        attr(&mut info, IFLA_INFO_DATA, &new);
        let mut m = ifinfo(ifindex, 0, 0);
        attr(&mut m, libc::IFLA_LINKINFO, &info);
        self.ask(&message(libc::RTM_NEWLINK, ACK, &m)).map(drop)
    }

    /// Let the kernel look for neighbors.
    pub fn arp_on(&self, ifindex: u32) -> io::Result<()> {
        self.ask(&message(libc::RTM_NEWLINK, ACK, &ifinfo(ifindex, 0, libc::IFF_NOARP as u32))).map(drop)
    }

    pub fn set_neighbor(&self, ifindex: u32, addr: IpAddr, nbma: Option<IpAddr>) -> io::Result<()> {
        let mut m = ndmsg(ifindex, addr, if nbma.is_some() { NUD_REACHABLE } else { 0 });
        let r = match nbma {
            Some(n) => {
                address(&mut m, libc::NDA_LLADDR, n);
                self.ask(&message(libc::RTM_NEWNEIGH, ACK | (libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16, &m))
            }
            None => self.ask(&message(libc::RTM_DELNEIGH, ACK, &m)),
        };
        match r {
            Err(e) if nbma.is_none() && e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            r => r.map(drop),
        }
    }

    /// For how long nothing has been sent to a neighbor; `None` if it is unknown. While
    /// it is reachable the kernel does not keep that, so then it counts as used.
    pub fn idle(&self, ifindex: u32, addr: IpAddr) -> io::Result<Option<Duration>> {
        let b = self.ask(&message(libc::RTM_GETNEIGH, 0, &ndmsg(ifindex, addr, 0)))?;
        let all = messages(&b);
        if all.first().is_some_and(|m| m.2.get(8..10) == Some(&NUD_REACHABLE.to_ne_bytes())) {
            return Ok(Some(Duration::ZERO));
        }
        // ndm_confirmed, ndm_used, ndm_updated, ndm_refcnt; in hundredths of seconds.
        let used = all.first().and_then(|m| find(&attrs(m.2.get(12..)?), libc::NDA_CACHEINFO)?.get(4..8)?.try_into().ok());
        Ok(used.map(|b| Duration::from_millis(10 * u32::from_ne_bytes(b) as u64)))
    }

    /// What has been reported about neighbors, but not what `not` has done. `None`: no more.
    pub fn read_neighbors(&self, not: u32) -> io::Result<Option<Vec<Neighbor>>> {
        let mut buf = vec![0; 32768];
        let Some(n) = receive(&self.0, &mut buf)? else { return Ok(None) };
        Ok(Some(messages(&buf[..n]).into_iter().filter(|m| m.1 != not).filter_map(|(ty, _, b)| Neighbor::parse(ty, b)).collect()))
    }
}

const NUD_REACHABLE: u16 = 2;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_GRE_LINK: u16 = 1;
const IFLA_GRE_LOCAL: u16 = 6;

fn address(o: &mut Vec<u8>, ty: u16, a: IpAddr) {
    match a {
        IpAddr::V4(a) => attr(o, ty, &a.octets()),
        IpAddr::V6(a) => attr(o, ty, &a.octets()),
    }
}

fn ndmsg(ifindex: u32, addr: IpAddr, state: u16) -> Vec<u8> {
    let family = if addr.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET } as u8;
    let mut m = vec![family, 0, 0, 0];
    m.extend(ifindex.to_ne_bytes());
    m.extend(state.to_ne_bytes());
    m.extend([0, 0]);
    address(&mut m, libc::NDA_DST, addr);
    m
}

fn ifinfo(ifindex: u32, flags: u32, change: u32) -> Vec<u8> {
    let mut o = vec![0; 4];
    [ifindex, flags, change].iter().for_each(|v| o.extend(v.to_ne_bytes()));
    o
}

#[derive(Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub ifindex: u32,
    pub addr: IpAddr,
    /// The kernel wants to know, rather than to tell.
    pub asking: bool,
    pub reachable: bool,
    pub nbma: Option<IpAddr>,
}

impl Neighbor {
    fn parse(ty: u16, b: &[u8]) -> Option<Neighbor> {
        if !matches!(ty, libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH | libc::RTM_GETNEIGH) {
            return None;
        }
        let state = u16::from_ne_bytes([*b.get(8)?, *b.get(9)?]);
        let a = attrs(b.get(12..)?);
        let addr = match find(&a, libc::NDA_DST)? {
            d if d.len() == 4 => IpAddr::from(<[u8; 4]>::try_from(d).ok()?),
            d => IpAddr::from(<[u8; 16]>::try_from(d).ok()?),
        };
        let ifindex = u32::from_ne_bytes(b[4..8].try_into().ok()?);
        let nbma = find(&a, libc::NDA_LLADDR).filter(|_| ty == libc::RTM_NEWNEIGH).and_then(|d| <[u8; 4]>::try_from(d).ok()).map(IpAddr::from);
        Some(Neighbor { ifindex, addr, nbma, asking: ty == libc::RTM_GETNEIGH, reachable: ty == libc::RTM_NEWNEIGH && state == NUD_REACHABLE })
    }
}

/// Packets from the netfilter target NFLOG.
pub struct Nflog(Netlink);

const ULOG_PACKET: u16 = 4 << 8;
const ULOG_CONFIG: u16 = 4 << 8 | 1;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_PAYLOAD: u16 = 9;

/// Interfaces (0: none) and content of a logged packet.
#[derive(Debug, PartialEq, Eq)]
pub struct Logged {
    pub input: u32,
    pub output: u32,
    pub packet: Vec<u8>,
}

impl Nflog {
    pub fn new(group: u16) -> io::Result<Nflog> {
        let s = Netlink::new(libc::NETLINK_NETFILTER, 0)?;
        let mut m = vec![0, 0];
        m.extend(group.to_be_bytes());
        attr(&mut m, NFULA_CFG_CMD, &[1]);
        s.ask(&message(ULOG_CONFIG, ACK, &m))?;
        Ok(Nflog(s))
    }
    pub fn fd(&self) -> RawFd {
        self.0.fd()
    }
    pub fn read(&self) -> io::Result<Option<Vec<Logged>>> {
        let mut buf = vec![0; 1 << 17];
        let Some(n) = receive(&self.0 .0, &mut buf)? else { return Ok(None) };
        Ok(Some(logged(&buf[..n])))
    }
}

fn logged(b: &[u8]) -> Vec<Logged> {
    let one = |(_, _, b): (u16, u32, &[u8])| {
        let a = attrs(b.get(4..)?);
        let index = |t| find(&a, t).and_then(|d| <[u8; 4]>::try_from(d).ok()).map_or(0, u32::from_be_bytes);
        Some(Logged { input: index(NFULA_IFINDEX_INDEV), output: index(NFULA_IFINDEX_OUTDEV), packet: find(&a, NFULA_PAYLOAD)?.to_vec() })
    };
    messages(b).into_iter().filter(|m| m.0 == ULOG_PACKET).filter_map(one).collect()
}

/// Have the kernel ask us about neighbors, and not send ICMP redirects, which would
/// compete with ours.
pub fn prepare(name: &str, v6: bool) -> io::Result<()> {
    let ip = if v6 { "ipv6" } else { "ipv4" };
    let set = |path: String, v: &str| std::fs::write(&path, v).map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")));
    set(format!("/proc/sys/net/{ip}/neigh/{name}/app_solicit"), "1")?;
    // Its own ARP packets would tell the peer that we have no address outside.
    set(format!("/proc/sys/net/{ip}/neigh/{name}/ucast_solicit"), "0")?;
    set(format!("/proc/sys/net/{ip}/neigh/{name}/mcast_solicit"), "0")?;
    if !v6 {
        for i in ["all", name] {
            set(format!("/proc/sys/net/ipv4/conf/{i}/send_redirects"), "0")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let mut m = vec![2, 0, 0, 0];
        m.extend(7u32.to_ne_bytes());
        m.extend([2, 0, 0, 0]);
        attr(&mut m, libc::NDA_DST, &[10, 0, 0, 1]);
        attr(&mut m, libc::NDA_LLADDR, &[0, 0, 0, 0]);
        let mut all = message(libc::RTM_NEWNEIGH, 0, &m);
        all.extend(message(libc::RTM_GETNEIGH, 0, &m));
        let v: Vec<Neighbor> = messages(&all).into_iter().filter_map(|m| Neighbor::parse(m.0, m.2)).collect();
        assert_eq!((v[0].ifindex, v[0].addr, v[0].asking, v[0].reachable), (7, "10.0.0.1".parse().unwrap(), false, true));
        assert_eq!((v[1].asking, v[1].reachable), (true, false));
        assert_eq!((v[0].nbma, v[1].nbma), ("0.0.0.0".parse().ok(), None));

        let mut m = vec![2, 0, 0, 1];
        attr(&mut m, NFULA_IFINDEX_INDEV, &5u32.to_be_bytes());
        attr(&mut m, NFULA_PAYLOAD, &[0x45, 1, 2]);
        let all = message(ULOG_PACKET, 0, &m);
        assert_eq!(logged(&all), [Logged { input: 5, output: 0, packet: vec![0x45, 1, 2] }]);
        for n in 0..all.len() {
            logged(&all[..n]);
        }
    }
}
