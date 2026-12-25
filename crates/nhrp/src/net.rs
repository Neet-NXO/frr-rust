//! What the protocol needs from Linux: packets to and from other ends of a multipoint
//! tunnel, the neighbor table, tunnel parameters, and packets logged by netfilter.

use crate::engine::Gre;
use netlink_packet_core::{
    NetlinkBuffer, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload, NetlinkSerializable, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_netfilter::nflog::{config_request, ConfigCmd, PacketNla, ULogMessage};
use netlink_packet_netfilter::{NetfilterMessage, NetfilterMessageInner, NetfilterProtoFamily};
use netlink_packet_route::link::{InfoData, InfoGre, InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage};
use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::protocols::{NETLINK_NETFILTER, NETLINK_ROUTE};
use proto_rt::sock::would_block;
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;
use sys::message::{receive, send, Control};
use sys::Link;

/// Packets with the outer address in place of a MAC address.
pub struct Tunnels(Socket);

impl From<OwnedFd> for Tunnels {
    fn from(fd: OwnedFd) -> Tunnels {
        Tunnels(fd.into())
    }
}
impl AsFd for Tunnels {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Tunnels {
    pub fn new() -> io::Result<Tunnels> {
        let s = Socket::new_raw(Domain::PACKET, Type::DGRAM.nonblocking().cloexec(), Some(Protocol::from(0)))?;
        sys::bind(&s, &Link { protocol: crate::packet::ETHERTYPE, ..Link::default() }.into())?;
        Ok(Tunnels(s))
    }
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    pub fn send(&self, ifindex: u32, to: IpAddr, ethertype: u16, data: &[u8]) -> io::Result<()> {
        let IpAddr::V4(to) = to else { return Err(io::ErrorKind::Unsupported.into()) };
        let mut a = Link { protocol: ethertype, ifindex, len: 4, addr: [0; 8] };
        a.addr[..4].copy_from_slice(&to.octets());
        send(&self.0, &a.into(), &[IoSlice::new(data)], &Control::<0>::default()).map(drop)
    }
    /// Length, interface and outer source of a packet.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, u32, Option<IpAddr>)>> {
        let (n, a) = match receive(&self.0, buf, &mut Control::<0>::default()) {
            Err(e) if would_block(&e) => return Ok(None),
            r => r?,
        };
        let a = a.to_link().unwrap_or_default();
        let from: [u8; 4] = a.addr[..4].try_into().unwrap_or_default();
        let from = (a.len == 4 && from != [0; 4]).then(|| Ipv4Addr::from(from).into());
        Ok(Some((n, a.ifindex, from)))
    }
}

/// The messages in a datagram, with the ports of their senders. Without those that
/// are not understood.
fn messages<M: NetlinkDeserializable>(mut b: &[u8]) -> Vec<(u32, NetlinkPayload<M>)> {
    let mut v = vec![];
    while let Ok(m) = NetlinkBuffer::new_checked(b) {
        let n = m.length() as usize;
        if let Ok(m) = NetlinkMessage::<M>::deserialize(&b[..n]) {
            v.push((m.header.port_number, m.payload));
        }
        b = b.get(n.next_multiple_of(4)..).unwrap_or_default();
    }
    v
}

pub struct Netlink {
    s: netlink_sys::Socket,
    /// The kernel's name for this socket.
    pub port: u32,
}

impl TryFrom<OwnedFd> for Netlink {
    type Error = io::Error;
    /// One that is set up already.
    fn try_from(fd: OwnedFd) -> io::Result<Netlink> {
        let s: netlink_sys::Socket = sys::from_fd(fd);
        let mut a = netlink_sys::SocketAddr::new(0, 0);
        s.get_address(&mut a)?;
        Ok(Netlink { s, port: a.port_number() })
    }
}
impl AsFd for Netlink {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.s.as_fd()
    }
}

impl Netlink {
    /// `groups`: as bits.
    fn new(proto: isize, groups: u32) -> io::Result<Netlink> {
        let mut s = netlink_sys::Socket::new(proto)?;
        s.set_non_blocking(true)?;
        let mut a = netlink_sys::SocketAddr::new(0, groups);
        s.bind(&a)?;
        s.get_address(&mut a)?;
        Ok(Netlink { s, port: a.port_number() })
    }
    /// For requests. The kernel answers before `send` returns.
    pub fn route() -> io::Result<Netlink> {
        Netlink::new(NETLINK_ROUTE, 0)
    }
    /// Reports on neighbors.
    pub fn neighbors() -> io::Result<Netlink> {
        Netlink::new(NETLINK_ROUTE, 1 << (libc::RTNLGRP_NEIGH - 1))
    }
    pub fn fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }

    /// The messages that wait, in a buffer of this size. `None`: there are none.
    fn read<M: NetlinkDeserializable>(&self, size: usize) -> io::Result<Option<Vec<(u32, NetlinkPayload<M>)>>> {
        let mut buf = vec![0; size];
        match self.s.recv(&mut &mut buf[..], 0) {
            Ok(n) => Ok(Some(messages(&buf[..n]))),
            Err(e) if would_block(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Send a request, and return the object in the answer if there is one.
    fn ask<M: NetlinkSerializable + NetlinkDeserializable>(&self, mut m: NetlinkMessage<M>) -> io::Result<Option<M>> {
        m.header.flags |= NLM_F_REQUEST;
        m.finalize();
        let mut b = vec![0; m.buffer_len()];
        m.serialize(&mut b);
        self.s.send(&b, 0)?;
        let mut found = None;
        for (_, p) in self.read(32768)?.ok_or(io::ErrorKind::WouldBlock)? {
            match p {
                NetlinkPayload::Error(e) if e.code.is_some() => return Err(e.to_io()),
                NetlinkPayload::InnerMessage(m) => found = found.or(Some(m)),
                _ => {}
            }
        }
        Ok(found)
    }

    fn request(&self, flags: u16, m: RouteNetlinkMessage) -> io::Result<Option<RouteNetlinkMessage>> {
        let mut h = NetlinkHeader::default();
        h.flags = flags;
        self.ask(NetlinkMessage::new(h, m.into()))
    }

    /// Parameters of a tunnel. `None`: this is not GRE over IPv4.
    fn link(&self, ifindex: u32) -> io::Result<Option<Vec<InfoGre>>> {
        let Some(RouteNetlinkMessage::NewLink(m)) = self.request(0, RouteNetlinkMessage::GetLink(link(ifindex)))? else { return Ok(None) };
        let info = m.attributes.into_iter().find_map(|a| if let LinkAttribute::LinkInfo(i) = a { Some(i) } else { None });
        Ok(info.into_iter().flatten().find_map(|i| if let LinkInfo::Data(InfoData::GreTun(d)) = i { Some(d) } else { None }))
    }

    /// `None`: this is not GRE over IPv4.
    pub fn gre(&self, ifindex: u32) -> io::Result<Option<Gre>> {
        let Some(info) = self.link(ifindex)? else { return Ok(None) };
        let link = info.iter().find_map(|i| if let InfoGre::Link(l) = i { Some(*l) } else { None }).unwrap_or(0);
        let local = info.iter().find_map(|i| if let InfoGre::Local(a) = i { Some(*a) } else { None });
        Ok(Some(Gre { link, local: local.filter(|a| !a.is_unspecified()) }))
    }

    /// Bind a tunnel to another interface and leave the rest as it is.
    pub fn set_link(&self, ifindex: u32, to: u32) -> io::Result<()> {
        let mut info = self.link(ifindex)?.ok_or(io::ErrorKind::Unsupported)?;
        info.retain(|i| !matches!(i, InfoGre::Link(_)));
        info.push(InfoGre::Link(to));
        let mut m = link(ifindex);
        m.attributes.push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::GreTun), LinkInfo::Data(InfoData::GreTun(info))]));
        self.request(NLM_F_ACK, RouteNetlinkMessage::NewLink(m)).map(drop)
    }

    /// Let the kernel look for neighbors.
    pub fn arp_on(&self, ifindex: u32) -> io::Result<()> {
        let mut m = link(ifindex);
        m.header.change_mask = LinkFlags::Noarp;
        self.request(NLM_F_ACK, RouteNetlinkMessage::NewLink(m)).map(drop)
    }

    pub fn set_neighbor(&self, ifindex: u32, addr: IpAddr, nbma: Option<IpAddr>) -> io::Result<()> {
        let mut m = neighbor(ifindex, addr);
        let Some(n) = nbma else {
            return match self.request(NLM_F_ACK, RouteNetlinkMessage::DelNeighbour(m)) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
                r => r.map(drop),
            };
        };
        m.header.state = NeighbourState::Reachable;
        let n = match n {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        m.attributes.push(NeighbourAttribute::LinkLayerAddress(n));
        self.request(NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, RouteNetlinkMessage::NewNeighbour(m)).map(drop)
    }

    /// For how long nothing has been sent to a neighbor; `None` if it is unknown. While
    /// it is reachable the kernel does not keep that, so then it counts as used.
    pub fn idle(&self, ifindex: u32, addr: IpAddr) -> io::Result<Option<Duration>> {
        let r = match self.request(0, RouteNetlinkMessage::GetNeighbour(neighbor(ifindex, addr))) {
            // Before Linux 5.0 one can only ask for all of them.
            Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => self.find_neighbor(ifindex, addr)?,
            r => r?,
        };
        let Some(RouteNetlinkMessage::NewNeighbour(m)) = r else { return Ok(None) };
        if m.header.state == NeighbourState::Reachable {
            return Ok(Some(Duration::ZERO));
        }
        // In hundredths of seconds.
        let used = m.attributes.iter().find_map(|a| if let NeighbourAttribute::CacheInfo(c) = a { Some(c.used) } else { None });
        Ok(used.map(|n| Duration::from_millis(10 * n as u64)))
    }

    fn find_neighbor(&self, ifindex: u32, addr: IpAddr) -> io::Result<Option<RouteNetlinkMessage>> {
        let mut m = neighbor(ifindex, addr);
        let what = std::mem::take(&mut m.attributes);
        let mut h = NetlinkHeader::default();
        h.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let mut m = NetlinkMessage::new(h, RouteNetlinkMessage::GetNeighbour(m).into());
        m.finalize();
        let mut b = vec![0; m.buffer_len()];
        m.serialize(&mut b);
        self.s.send(&b, 0)?;
        let mut found = None;
        // All of it has to be read, or it would be the answer to the next request.
        while let Some(part) = self.read(32768)? {
            for (_, p) in part {
                match p {
                    NetlinkPayload::Done(_) => return Ok(found),
                    NetlinkPayload::Error(e) if e.code.is_some() => return Err(e.to_io()),
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) if m.header.ifindex == ifindex && what.iter().all(|a| m.attributes.contains(a)) => found = Some(RouteNetlinkMessage::NewNeighbour(m)),
                    _ => {}
                }
            }
        }
        Ok(found)
    }

    /// What has been reported about neighbors, but not what `not` has done. `None`: no more.
    pub fn read_neighbors(&self, not: u32) -> io::Result<Option<Vec<Neighbor>>> {
        let all = self.read(32768)?;
        Ok(all.map(|all| all.into_iter().filter(|m| m.0 != not).filter_map(|m| Neighbor::new(m.1)).collect()))
    }
}

fn link(ifindex: u32) -> LinkMessage {
    let mut m = LinkMessage::default();
    m.header.index = ifindex;
    m
}

fn neighbor(ifindex: u32, addr: IpAddr) -> NeighbourMessage {
    let mut m = NeighbourMessage::default();
    m.header.ifindex = ifindex;
    let (family, a) = match addr {
        IpAddr::V4(a) => (AddressFamily::Inet, NeighbourAddress::Inet(a)),
        IpAddr::V6(a) => (AddressFamily::Inet6, NeighbourAddress::Inet6(a)),
    };
    m.header.family = family;
    m.attributes.push(NeighbourAttribute::Destination(a));
    m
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
    fn new(m: NetlinkPayload<RouteNetlinkMessage>) -> Option<Neighbor> {
        use RouteNetlinkMessage::{DelNeighbour, GetNeighbour, NewNeighbour};
        let NetlinkPayload::InnerMessage(m) = m else { return None };
        let (new, asking) = (matches!(m, NewNeighbour(_)), matches!(m, GetNeighbour(_)));
        let (NewNeighbour(m) | DelNeighbour(m) | GetNeighbour(m)) = m else { return None };
        let addr = m.attributes.iter().find_map(|a| match a {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => Some(IpAddr::V4(*a)),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => Some(IpAddr::V6(*a)),
            _ => None,
        })?;
        let mac = m.attributes.iter().find_map(|a| if let NeighbourAttribute::LinkLayerAddress(b) = a { Some(b) } else { None });
        let nbma = mac.filter(|_| new).and_then(|d| <[u8; 4]>::try_from(&d[..]).ok()).map(IpAddr::from);
        Some(Neighbor { ifindex: m.header.ifindex, addr, nbma, asking, reachable: new && m.header.state == NeighbourState::Reachable })
    }
}

/// Packets from the netfilter target NFLOG.
pub struct Nflog(pub Netlink);

/// Interfaces (0: none) and content of a logged packet.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Logged {
    pub input: u32,
    pub output: u32,
    pub packet: Vec<u8>,
}

impl Nflog {
    pub fn new(group: u16) -> io::Result<Nflog> {
        let s = Netlink::new(NETLINK_NETFILTER, 0)?;
        s.ask(config_request(NetfilterProtoFamily::Unspec, group, vec![ConfigCmd::Bind.into()]))?;
        Ok(Nflog(s))
    }
    pub fn fd(&self) -> RawFd {
        self.0.fd()
    }
    pub fn read(&self) -> io::Result<Option<Vec<Logged>>> {
        Ok(self.0.read(1 << 17)?.map(|all| all.into_iter().filter_map(|m| logged(m.1)).collect()))
    }
}

fn logged(m: NetlinkPayload<NetfilterMessage>) -> Option<Logged> {
    let NetlinkPayload::InnerMessage(m) = m else { return None };
    let NetfilterMessageInner::ULog(ULogMessage::Packet(all)) = m.inner else { return None };
    let (mut l, mut some) = (Logged::default(), false);
    for a in all {
        match a {
            PacketNla::IfIndexInDev(i) => l.input = i,
            PacketNla::IfIndexOutDev(i) => l.output = i,
            PacketNla::Payload(p) => (l.packet, some) = (p, true),
            _ => {}
        }
    }
    some.then_some(l)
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

    /// A message as the kernel writes it: type, body, attributes.
    fn raw(ty: u16, body: &[u8], attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut o = [&[0; 4][..], &ty.to_ne_bytes(), &[0; 10], body].concat();
        for (ty, data) in attrs {
            o.extend(((data.len() + 4) as u16).to_ne_bytes());
            o.extend(ty.to_ne_bytes());
            o.extend(*data);
            o.resize(o.len().next_multiple_of(4), 0);
        }
        let n = o.len() as u32;
        o[..4].copy_from_slice(&n.to_ne_bytes());
        o
    }

    #[test]
    fn parsing() {
        let body = [&[2, 0, 0, 0][..], &7u32.to_ne_bytes(), &[2, 0, 0, 0]].concat();
        let a: [(u16, &[u8]); 2] = [(libc::NDA_DST, &[10, 0, 0, 1]), (libc::NDA_LLADDR, &[0, 0, 0, 0])];
        let mut all = raw(libc::RTM_NEWNEIGH, &body, &a);
        all.extend(raw(libc::RTM_GETNEIGH, &body, &a));
        let v: Vec<Neighbor> = messages(&all).into_iter().filter_map(|m| Neighbor::new(m.1)).collect();
        assert_eq!((v[0].ifindex, v[0].addr, v[0].asking, v[0].reachable), (7, "10.0.0.1".parse().unwrap(), false, true));
        assert_eq!((v[1].asking, v[1].reachable), (true, false));
        assert_eq!((v[0].nbma, v[1].nbma), ("0.0.0.0".parse().ok(), None));
        for n in 0..all.len() {
            messages::<RouteNetlinkMessage>(&all[..n]);
        }

        // From the netfilter subsystem ULOG: input interface and payload.
        let all = raw(4 << 8, &[2, 0, 0, 1], &[(4, &5u32.to_be_bytes()), (9, &[0x45, 1, 2])]);
        let v: Vec<Logged> = messages(&all).into_iter().filter_map(|m| logged(m.1)).collect();
        assert_eq!(v, [Logged { input: 5, output: 0, packet: vec![0x45, 1, 2] }]);
        for n in 0..all.len() {
            messages::<NetfilterMessage>(&all[..n]);
        }
    }
}
