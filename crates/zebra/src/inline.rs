//! Routes for kernels without next hop objects (Linux before 5.3), or if these are not to be
//! used (`no zebra nexthop kernel enable`): each route carries its next hops itself, so a
//! change of a next hop means writing all routes that use it.
//!
//! IPv4 routes are replaced, which is atomic in all versions. IPv6 routes are not: what
//! `NLM_F_REPLACE` does to a route with several next hops differs between versions, from
//! replacing only one of them, by way of a corrupted list, to adding the new route next
//! to the old one. So it is not used. A new IPv6 route is added with the other one of two
//! metrics, and then the old one is deleted next hop by next hop. At any time the kernel
//! has one of them or both.

use crate::net::KRoute;
use crate::nl::{self, MsgBuf, NlSock};
use crate::rib::{is_our_rtprot, KERNEL_METRIC};
use crate::server::SID_METRIC;
use crate::table::{FastMap, PrefixTable};
use rib_api::{Encap, NextHop, Prefix};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// What the kernel can do with routes.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    /// Next hop objects.
    pub objects: bool,
    /// Routes can say how packets are to be encapsulated, with labels for example.
    pub encap: bool,
    /// IPv4 routes through IPv6 neighbors.
    pub via6: bool,
    /// Next hop objects for bridges, to balance between several tunnel endpoints.
    pub bridge_groups: bool,
}

/// `rtnetlink` knows the attribute if it finds fault with this value. A kernel that does
/// not know it looks for the route, which does not exist.
fn finds_fault(s: &mut NlSock, attr: u16, value: &[u8]) -> bool {
    // TEST-NET-1, with a metric that nobody uses.
    let b = nl::rtmsg(false, 32, libc::RT_TABLE_MAIN as u32, 0, 0, 0, 0);
    let r = s.request(libc::RTM_DELROUTE, 0, &b, |m| {
        m.attr(libc::RTA_DST, &[192, 0, 2, 253]);
        m.u32(libc::RTA_PRIORITY, 0xfeed_f00d);
        m.attr(attr, value);
    });
    !matches!(r, Err(e) if e.errno == libc::ESRCH || e.errno == libc::ENETUNREACH)
}

impl Caps {
    pub const ALL: Caps = Caps { objects: true, encap: true, via6: true, bridge_groups: true };

    /// Find out by trying, as distributions add features to old kernels.
    /// `FRR_TEST_LACKS`, for tests, names some that are to be taken for missing.
    pub fn find(s: &mut NlSock) -> Caps {
        let objects = !matches!(crate::net::dump_nexthops(s), Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)));
        let gw = [&(libc::AF_INET6 as u16).to_ne_bytes()[..], &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]].concat();
        // Only to be replaced, so a kernel that knows what is meant finds nothing.
        let r = s.request(nl::RTM_NEWNEXTHOP, nl::NLM_F_REPLACE, &nl::nhmsg(libc::AF_INET as u8, 0, 0), |m| {
            m.u32(nl::NHA_ID, 0xfeed_f00d);
            m.attr(nl::NHA_FDB, &[]);
            m.attr(nl::NHA_GATEWAY, &[192, 0, 2, 253]);
        });
        let c = Caps {
            objects,
            bridge_groups: objects && matches!(r, Err(e) if e.errno == libc::ENOENT),
            encap: finds_fault(s, nl::RTA_ENCAP_TYPE, &[0]),
            // Between those that ignore it and those that know it are some that refuse it.
            via6: finds_fault(s, nl::RTA_VIA, &[0]) && !finds_fault(s, nl::RTA_VIA, &gw),
        };
        let off = std::env::var("FRR_TEST_LACKS").unwrap_or_default();
        let off = |n: &str| off.split(',').any(|o| o == n);
        let objects = c.objects && !off("nexthop-objects");
        Caps { objects, encap: c.encap && !off("encap"), via6: c.via6 && !off("via6"), bridge_groups: c.bridge_groups && objects }
    }

    /// Why a route of the family cannot have this next hop.
    pub fn refuses(&self, v6: bool, gw: Option<IpAddr>, encap: &Encap) -> Option<&'static str> {
        match encap {
            Encap::Mpls(_) if !self.encap => return Some("labels on routes (Linux 4.3)"),
            Encap::Srv6(_) if !self.encap => return Some("SRv6 encapsulation (Linux 4.10)"),
            _ => {}
        }
        (!v6 && !self.via6 && gw.is_some_and(|g| g.is_ipv6())).then_some("IPv4 routes through IPv6 neighbors (Linux 5.2)")
    }
}

/// One next hop as it is written into a route.
#[derive(Clone, Copy, Debug)]
pub struct Hop {
    pub gw: Option<IpAddr>,
    pub ifindex: u32,
    pub onlink: bool,
    pub weight: u8,
    pub encap: Encap,
    /// VNI and endpoint for a tunnel device that serves many networks.
    pub direct: Option<(u32, IpAddr)>,
}

impl Hop {
    fn flags(&self) -> u32 {
        if self.onlink { nl::RTNH_F_ONLINK } else { 0 }
    }
    fn put(&self, m: &mut MsgBuf, v6: bool) {
        match self.gw {
            Some(g) if g.is_ipv6() != v6 => m.via(nl::RTA_VIA, g),
            Some(g) => m.ip(libc::RTA_GATEWAY, g),
            None => {}
        }
        match self.direct {
            Some((vni, vtep)) => nl::put_vxlan_encap(m, nl::RTA_ENCAP_TYPE, nl::RTA_ENCAP, vni, vtep),
            None => nl::put_encap(m, nl::RTA_ENCAP_TYPE, nl::RTA_ENCAP, &self.encap),
        }
    }
}

/// The flags for the header of a route with these next hops.
pub fn flags(hops: &[Hop]) -> u32 {
    if let [h] = hops { h.flags() } else { 0 }
}

pub fn put_hops(m: &mut MsgBuf, v6: bool, hops: &[Hop]) {
    if let [h] = hops {
        m.u32(libc::RTA_OIF, h.ifindex);
        return h.put(m, v6);
    }
    m.nest(libc::RTA_MULTIPATH, |m| hops.iter().for_each(|h| {
        // struct rtnexthop { u16 len; u8 flags; u8 weight - 1; int ifindex }
        let at = m.buf.len();
        m.buf.extend([0, 0, h.flags() as u8, h.weight.max(1) - 1]);
        m.buf.extend(h.ifindex.to_ne_bytes());
        h.put(m, v6);
        let len = (m.buf.len() - at) as u16;
        m.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }));
}

/// A next hop of an IPv6 route in the kernel: which of the two metrics the route has, and
/// what is needed to delete it. Interface 0: the route rejects packets.
pub type Leg = (bool, Option<IpAddr>, u32);

pub fn metric(other: bool) -> u32 {
    KERNEL_METRIC + u32::from(other)
}

pub fn either(m: u32) -> bool {
    m == metric(false) || m == metric(true)
}

/// Could we have installed it?
pub fn is_ours(r: &KRoute) -> bool {
    is_our_rtprot(r.proto) && (r.metric == metric(false) || r.prefix.is_ipv6() && r.metric == metric(true))
}

fn legs(r: &KRoute) -> Vec<Leg> {
    let other = r.metric == metric(true);
    if r.nhid != 0 || r.ty != libc::RTN_UNICAST {
        return vec![whole(other)];
    }
    r.nhs.iter().map(|n| (other, n.gateway, n.ifindex)).collect()
}

/// A route that rejects packets, or one with a next hop object. It goes as a whole.
fn whole(other: bool) -> Leg {
    (other, None, 0)
}

/// The IPv6 routes of ours in the kernel, by table. Those for some sources only are under
/// the id of their pseudo VRF, see [`crate::rib::SOURCES`]. The value in the table is the
/// position of the list of next hops, which routes share.
#[derive(Default)]
pub struct Placed {
    tables: FastMap<u32, PrefixTable>,
    lists: Vec<(Vec<Leg>, u32)>,
    ids: HashMap<Vec<Leg>, u32>,
    free: Vec<u32>,
}

impl Placed {
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Take note of a route that has a next hop object, or was written like one.
    pub fn set_whole(&mut self, table: u32, p: &Prefix) {
        self.set(table, p, vec![whole(false)]);
    }

    /// The metric that is only used without next hop objects is not to be there any more.
    /// Returns what is to be deleted.
    pub fn leave(&mut self, table: u32, p: &Prefix) -> Vec<Leg> {
        if self.is_empty() || !p.is_ipv6() {
            return vec![];
        }
        let v = self.get(table, p).iter().filter(|l| l.0).copied().collect();
        self.set(table, p, vec![]);
        v
    }

    pub fn get(&self, table: u32, p: &Prefix) -> &[Leg] {
        self.tables.get(&table).and_then(|t| t.get(p)).map_or(&[], |i| &self.lists[i as usize].0)
    }

    pub fn set(&mut self, table: u32, p: &Prefix, mut l: Vec<Leg>) {
        l.sort_unstable();
        let new = (!l.is_empty()).then(|| match self.ids.get(&l) {
            Some(i) => {
                self.lists[*i as usize].1 += 1;
                *i
            }
            None => {
                let i = self.free.pop().unwrap_or(self.lists.len() as u32);
                if i as usize == self.lists.len() {
                    self.lists.push(Default::default());
                }
                self.lists[i as usize] = (l.clone(), 1);
                self.ids.insert(l, i);
                i
            }
        });
        let old = self.tables.entry(table).or_default().update(p, |v| std::mem::replace(v, new));
        if let Some(i) = old {
            let e = &mut self.lists[i as usize];
            e.1 -= 1;
            if e.1 == 0 {
                self.ids.remove(&std::mem::take(&mut e.0));
                self.free.push(i);
            }
        }
    }

    /// Everything, for [`Placed::set`].
    pub fn all(&self) -> Vec<(u32, Prefix, &[Leg])> {
        let mut v = vec![];
        self.tables.iter().for_each(|(t, l)| l.for_each(|p, i| v.push((*t, p, &self.lists[i as usize].0[..]))));
        v
    }

    /// What the kernel really has.
    pub fn read(&mut self, routes: &[KRoute]) {
        let old: Vec<(u32, Prefix)> = self.tables.iter().filter(|(t, _)| **t < crate::rib::SOURCES).flat_map(|(t, l)| {
            let mut v = vec![];
            l.for_each(|p, _| v.push((*t, p)));
            v
        }).collect();
        old.into_iter().for_each(|(t, p)| self.set(t, &p, vec![]));
        let mut all: HashMap<(u32, Prefix), Vec<Leg>> = HashMap::new();
        for r in routes.iter().filter(|r| r.prefix.is_ipv6() && is_ours(r)) {
            all.entry((r.table, r.prefix)).or_default().extend(legs(r));
        }
        all.into_iter().for_each(|((t, p), l)| self.set(t, &p, l));
    }

    /// Where to put a new route, and what to delete before and after that.
    pub fn plan(&self, table: u32, p: &Prefix) -> (bool, Vec<Leg>, Vec<Leg>) {
        let old = self.get(table, p);
        // Both only if something went wrong.
        let to = old.iter().any(|l| !l.0);
        let (before, after) = old.iter().partition(|l| l.0 == to);
        (to, before, after)
    }
}

/// Tells apart what routes do, for comparing them with the kernel's.
pub fn digest(v6: bool, reject: bool, hops: impl Iterator<Item = (Option<IpAddr>, u32, u8)>) -> u32 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    if reject {
        return 1;
    }
    // The kernel may list them in another order.
    let sum = hops.map(|(g, i, w)| {
        // Older kernels do not keep the weights of IPv6 routes.
        BuildHasherDefault::<DefaultHasher>::default().hash_one((g, i, if v6 { 1 } else { w.max(1) })) as u32
    }).fold(0u32, u32::wrapping_add);
    sum & 0x7fff_ffff | 0x4000_0000
}

pub fn digest_of(r: &KRoute) -> u32 {
    if r.nhid != 0 {
        return 0; // Not as it should be, wherever it leads.
    }
    digest(r.prefix.is_ipv6(), r.ty != libc::RTN_UNICAST, r.nhs.iter().map(|n| (n.gateway, n.ifindex, n.weight)))
}

/// Older kernels list the next hops of an IPv6 route one by one.
pub fn merge(all: Vec<KRoute>) -> Vec<KRoute> {
    let mut out: Vec<KRoute> = vec![];
    let mut at: HashMap<(u32, Prefix, u32), usize> = HashMap::new();
    for r in all {
        if !r.prefix.is_ipv6() || r.nhid != 0 {
            out.push(r);
            continue;
        }
        match at.get(&(r.table, r.prefix, r.metric)) {
            Some(i) => {
                let same = |a: &NextHop, b: &NextHop| (a.gateway, a.ifindex) == (b.gateway, b.ifindex);
                let have = &mut out[*i].nhs;
                for n in r.nhs {
                    if !have.iter().any(|h| same(h, &n)) {
                        have.push(n);
                    }
                }
            }
            None => {
                at.insert((r.table, r.prefix, r.metric), out.len());
                out.push(r);
            }
        }
    }
    out
}

/// `source`: for packets from there only.
pub fn put_delete6(m: &mut MsgBuf, seq: u32, table: u32, source: Option<&Prefix>, p: &Prefix, (other, gw, ifindex): Leg) {
    let mut b = nl::rtmsg(true, p.len(), table, 0, 0, 0, 0);
    b[2] = source.map_or(0, Prefix::len);
    m.begin(libc::RTM_DELROUTE, 0, seq, &b);
    if let Some(s) = source {
        m.ip(libc::RTA_SRC, s.addr());
    }
    if !p.is_default() {
        m.ip(libc::RTA_DST, p.addr());
    }
    m.u32(libc::RTA_TABLE, table);
    m.u32(libc::RTA_PRIORITY, metric(other));
    if let Some(g) = gw {
        m.ip(libc::RTA_GATEWAY, g);
    }
    if ifindex != 0 {
        m.u32(libc::RTA_OIF, ifindex);
    }
    m.end();
}

/// Messages for others who follow our routes. They need not know of the two metrics, and
/// see one message for each change.
pub fn export(b: &crate::dplane::Batch) -> Vec<u8> {
    let mut out = vec![];
    let mut at = 0;
    for m in nl::Msgs(&b.msgs.buf) {
        let len = nl::rd32(&b.msgs.buf, at) as usize;
        let raw = &b.msgs.buf[at..at + len];
        let six = m.body.first() == Some(&(libc::AF_INET6 as u8));
        let start = out.len();
        // A new route takes the place of the old one.
        if !(six && m.ty == libc::RTM_DELROUTE && b.keys.get(m.seq as usize) == Some(&crate::dplane::Key::Delete)) {
            out.extend_from_slice(raw);
            if six && matches!(m.ty, libc::RTM_NEWROUTE | libc::RTM_DELROUTE) {
                one_metric(&mut out[start + 16..]);
            }
        }
        at += (len + 3) & !3;
    }
    out
}

/// Change the metric in a message about a route to the usual one.
fn one_metric(body: &mut [u8]) {
    let mut at = 12;
    while at + 8 <= body.len() {
        let (len, ty) = (nl::rd16(body, at) as usize, nl::rd16(body, at + 2));
        if ty == libc::RTA_PRIORITY {
            return body[at + 4..at + 8].copy_from_slice(&KERNEL_METRIC.to_ne_bytes());
        }
        at += (len.max(4) + 3) & !3;
    }
}

/// The IPv6 routes of ours in a dump, each as one message without its header.
pub fn whole6(s: &mut NlSock, mut send: impl FnMut(&[u8])) {
    let mut all = vec![];
    let r = s.dump(libc::RTM_GETROUTE, &nl::rtmsg(true, 0, 0, 0, 0, 0, 0), |_| {}, |m| {
        // Without IPv6 the kernel gives IPv4 routes instead.
        if let Some(r) = crate::net::parse_route(m.body).filter(|r| r.prefix.is_ipv6() && (is_ours(r) || is_our_rtprot(r.proto) && r.metric == SID_METRIC)) {
            all.push((r, m.body.to_vec()));
        }
    });
    if r.is_err() {
        return; // No IPv6.
    }
    let mut parts: HashMap<(u32, Prefix), usize> = HashMap::new();
    all.iter().for_each(|(r, _)| *parts.entry((r.table, r.prefix)).or_default() += 1);
    let encap = |b: &[u8]| nl::Attrs::after(b, 12).any(|a| a.0 == nl::RTA_ENCAP);
    let (raw, plain): (Vec<_>, Vec<_>) = all.into_iter().partition(|(r, b)| parts[&(r.table, r.prefix)] == 1 || encap(b));
    for (r, mut b) in raw {
        if either(r.metric) {
            one_metric(&mut b);
        }
        send(&b);
    }
    for r in merge(plain.into_iter().map(|r| KRoute { metric: KERNEL_METRIC, ..r.0 }).collect()) {
        let hops: Vec<Hop> = r.nhs.iter().map(|n| Hop { gw: n.gateway, ifindex: n.ifindex, onlink: n.onlink, weight: n.weight, encap: Encap::None, direct: None }).collect();
        let mut m = MsgBuf::new();
        m.begin(libc::RTM_NEWROUTE, 0, 0, &nl::rtmsg(true, r.prefix.len(), r.table, r.proto, 0, r.ty, flags(&hops)));
        if !r.prefix.is_default() {
            m.ip(libc::RTA_DST, r.prefix.addr());
        }
        m.u32(libc::RTA_TABLE, r.table);
        m.u32(libc::RTA_PRIORITY, r.metric);
        if r.ty == libc::RTN_UNICAST {
            put_hops(&mut m, true, &hops);
        }
        m.end();
        send(&m.buf[16..]);
    }
}

/// Delete all routes in these tables of the kernel that are, or look like, ours.
pub fn sweep(s: &mut NlSock, tables: impl Fn(u32) -> bool) {
    let mut doomed = vec![];
    if let Err(e) = crate::net::dump_routes(s, 0, |r| if is_ours(&r) && tables(r.table) { doomed.push(r) }) {
        crate::log!("reading old routes: {e}");
    }
    // Answers come for failures only, such as for what is gone already; many at a time.
    for part in doomed.chunks(256) {
        let mut m = MsgBuf::new();
        for r in part {
            if r.prefix.is_ipv6() {
                legs(r).into_iter().for_each(|l| put_delete6(&mut m, 0, r.table, None, &r.prefix, l));
                continue;
            }
            m.begin(libc::RTM_DELROUTE, 0, 0, &nl::rtmsg(false, r.prefix.len(), r.table, 0, 0, 0, 0));
            if !r.prefix.is_default() {
                m.ip(libc::RTA_DST, r.prefix.addr());
            }
            m.u32(libc::RTA_TABLE, r.table);
            m.u32(libc::RTA_PRIORITY, r.metric);
            m.end();
        }
        s.send_and_forget(&m.buf);
        while let Ok(Some(_)) = s.recv(false) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_metrics() {
        let mut k = Placed::default();
        let p: Prefix = "2001:db8::/32".parse().unwrap();
        let gw = |n: u16| Some(IpAddr::from([0xfe80, 0, 0, 0, 0, 0, 0, n]));
        assert_eq!(k.plan(254, &p), (false, vec![], vec![]));
        k.set(254, &p, vec![(false, gw(2), 3), (false, gw(1), 2)]);
        // The new one goes elsewhere, and all next hops of the old one are deleted afterwards.
        assert_eq!(k.plan(254, &p), (true, vec![], vec![(false, gw(1), 2), (false, gw(2), 3)]));
        assert_eq!(k.plan(10, &p), (false, vec![], vec![]));
        k.set(254, &p, vec![(true, None, 0)]);
        assert_eq!(k.plan(254, &p), (false, vec![], vec![(true, None, 0)]));
        // After a mishap: first make room.
        k.set(254, &p, vec![(true, None, 0), (false, gw(1), 2)]);
        assert_eq!(k.plan(254, &p), (true, vec![(true, None, 0)], vec![(false, gw(1), 2)]));
        k.set(254, &p, vec![]);
        assert!(k.ids.is_empty() && k.get(254, &p).is_empty());
    }

    #[test]
    fn digests() {
        let hop = |n: u8, w| (Some(IpAddr::from([10, 0, 0, n])), 3u32, w);
        let d = |v6, l: &[(Option<IpAddr>, u32, u8)]| digest(v6, false, l.iter().copied());
        assert_eq!(d(false, &[hop(1, 1), hop(2, 5)]), d(false, &[hop(2, 5), hop(1, 1)]));
        assert_ne!(d(false, &[hop(1, 1), hop(2, 5)]), d(false, &[hop(2, 4), hop(1, 1)]));
        assert_eq!(d(true, &[hop(1, 1), hop(2, 5)]), d(true, &[hop(2, 4), hop(1, 1)]));
        assert_ne!(d(false, &[hop(1, 1)]), d(false, &[hop(1, 1), hop(1, 1)]));
        assert_eq!(digest(true, true, [].into_iter()), 1);
    }
}
