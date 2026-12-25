//! IPv6 routes for packets from certain sources only (`ipv6 route P from S`).
//!
//! There are few, so each source prefix has a table of its own: a pseudo VRF that
//! writes to the kernel's table of the VRF it belongs to. Nothing looks up next hops
//! there, and nobody is told about its routes; that is how FRR's protocols treat them.
//!
//! The kernel has no next hop objects for such routes. Each has its next hops itself,
//! so it is written again whenever they change.
//!
//! And it does not look at the ordinary route for a destination once there is one for some
//! source: packets from elsewhere would take a less specific route, or none. So the
//! ordinary route is written once more for each half of all sources.

use super::*;

/// Ids of the pseudo VRFs start here.
pub const SOURCES: u32 = 0xfff0_0000;

/// A route of ours for some sources: kernel table, source, destination.
pub type SourceRoute = (u32, Prefix, Prefix);

/// The two halves of all sources.
fn halves() -> [Prefix; 2] {
    [0, 1u128 << 127].map(|a| Prefix::new(std::net::Ipv6Addr::from(a).into(), 1))
}

impl Rib {
    /// Keep the copies of ordinary routes in line that those for some sources hide.
    pub(super) fn cover_sources(&mut self) {
        let mut want: HashSet<(u32, Prefix)> = HashSet::new();
        for v in self.vrfs.values() {
            let Some((base, _)) = v.source else { continue };
            v.table.for_each(|p, slot| {
                if self.core.best(slot, Group::active).is_some_and(|k| k.proto != Proto::Table) {
                    want.insert((base, p));
                }
            });
        }
        let old = std::mem::replace(&mut self.core.covered, want.clone());
        for (base, p) in old.union(&want) {
            let best = self.vrfs.get(base).filter(|_| want.contains(&(*base, *p))).and_then(|v| self.core.best(v.table.get(p)?, Group::active));
            let copy = best.map(|k| {
                let key = &self.core.groups[k.group].key;
                // In the VRF, and without what a route map has denied.
                let hops = key.hops().map(|n| NextHop { vrf: n.vrf.or(Some(VrfId(*base))), ..*n }).collect();
                RouteAttrs { group: NextHopGroup::new(hops, key.nhs.recursive), distance: 255, src: k.map_src.or(k.src), mtu: key.mtu, ..RouteAttrs::new(NextHopGroup::new(vec![], true), 255) }
            });
            for h in halves() {
                let id = if copy.is_some() { self.source_table(*base, h) } else { self.find_source(*base, &h) };
                if let Some(id) = id {
                    self.set(id, *p, Proto::Table, copy.as_ref().ok_or(0));
                }
            }
        }
    }

    /// The table for routes of `vrf` that are for packets from `source`.
    pub fn source_table(&mut self, vrf: u32, source: Prefix) -> Option<u32> {
        if let Some(id) = self.find_source(vrf, &source) {
            return Some(id);
        }
        let table = self.vrfs.get(&vrf)?.table_id;
        let id = (SOURCES..MULTICAST).find(|i| !self.vrfs.contains_key(i) && !self.dying.iter().any(|d| d.id == *i))?;
        self.vrfs.insert(id, VrfRib { source: Some((vrf, source)), ..VrfRib::new(id, table) });
        // The route maps are those of the VRF.
        self.maps.alias.insert(id, vrf);
        Some(id)
    }

    pub fn find_source(&self, vrf: u32, source: &Prefix) -> Option<u32> {
        self.vrfs.values().find(|v| v.source == Some((vrf, *source))).map(|v| v.id)
    }

    /// Those of a VRF, with their ids.
    pub fn sources(&self, vrf: u32) -> Vec<(u32, Prefix)> {
        let mut v: Vec<_> = self.vrfs.values().filter_map(|v| v.source.filter(|s| s.0 == vrf).map(|s| (v.id, s.1))).collect();
        v.sort_by_key(|s| s.1);
        v
    }

    /// The kernel lost this route, or somebody removed it.
    pub fn source_route_gone(&mut self, (table, source, p): &SourceRoute) {
        let id = self.vrfs.values().find(|v| v.table_id == *table && v.source.is_some_and(|s| s.1 == *source)).map(|v| v.id);
        id.into_iter().for_each(|id| self.reassert(id, *p));
    }

    /// Compare with all that the kernel has. What is missing is written again; the
    /// result should not be there.
    pub fn audit_sources(&mut self, have: &HashSet<SourceRoute>) -> Vec<SourceRoute> {
        let mut known = HashSet::new();
        let mut lost = vec![];
        for v in self.vrfs.values() {
            let Some((_, source)) = v.source else { continue };
            v.table.for_each(|p, slot| {
                let r = (v.table_id, source, p);
                if slot & INSTALLED != 0 {
                    known.insert(r);
                    if !have.contains(&r) {
                        lost.push((v.id, p));
                    }
                }
            });
        }
        lost.into_iter().for_each(|(v, p)| self.reassert(v, p));
        have.difference(&known).copied().collect()
    }

    /// Write routes again whose next hops have changed.
    pub(super) fn rewrite_sources(&mut self, hit: impl Fn(u32, &Group) -> bool) {
        let core = &self.core;
        for v in self.vrfs.values_mut().filter(|v| v.source.is_some()) {
            let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
            v.table.for_each_mut(|p, slot| {
                let best = core.best(*slot, Group::active);
                if *slot & (INSTALLED | QUEUED) == INSTALLED && best.is_some_and(|k| hit(k.group, &core.groups[k.group])) {
                    *slot |= QUEUED;
                    q.push(p);
                }
            });
        }
    }

    pub(super) fn has_sources(&self) -> bool {
        !self.maps.alias.is_empty()
    }
}

impl Core {
    /// Write what the kernel should have for `p` in the table of a source.
    pub(super) fn encode_source(&mut self, v: &mut VrfRib, source: Prefix, p: Prefix) {
        let (vrf, table) = (v.id, v.table_id);
        v.table.update(&p, |val| {
            let Some(slot) = *val else { return };
            let mut slot = slot & !(QUEUED | FAILED);
            let want = self.best(slot, Group::active).and_then(|k| k.kernel());
            let start = |m: &mut MsgBuf, seq: u32, new: bool, proto: u8, ty: u8| {
                let mut b = nl::rtmsg(true, p.len(), table, proto, 0, ty, 0);
                b[2] = source.len();
                let (what, flags) = if new { (libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE) } else { (libc::RTM_DELROUTE, 0) };
                m.begin(what, flags, seq, &b);
                if !p.is_default() {
                    m.ip(libc::RTA_DST, p.addr());
                }
                m.ip(libc::RTA_SRC, source.addr());
                m.u32(libc::RTA_TABLE, table);
                m.u32(libc::RTA_PRIORITY, KERNEL_METRIC);
            };
            if let Some((g, proto, src)) = want {
                slot |= INSTALLED;
                let hops = self.groups[g].resolved.clone();
                let mtu = self.groups[g].key.mtu;
                let ty = match hops[0] {
                    Rnh { reject: true, .. } => libc::RTN_UNREACHABLE,
                    Rnh { ifindex: 0, .. } => libc::RTN_BLACKHOLE,
                    _ => libc::RTN_UNICAST,
                };
                self.msg(Key::Route { vrf, prefix: p, installed: Some(proto) }, |m, seq| {
                    start(m, seq, true, rtprot(proto), ty);
                    if let Some(a) = src {
                        m.ip(libc::RTA_PREFSRC, a);
                    }
                    if let Some(mtu) = mtu {
                        m.nest(libc::RTA_METRICS, |m| m.u32(nl::RTAX_MTU, mtu));
                    }
                    if ty == libc::RTN_UNICAST {
                        put_hops(m, &hops);
                    }
                    m.end();
                });
            } else if slot & INSTALLED != 0 {
                slot &= !INSTALLED;
                self.msg(Key::Route { vrf, prefix: p, installed: None }, |m, seq| {
                    start(m, seq, false, 0, 0);
                    m.end();
                });
            }
            self.leave_inline(vrf, table, Some(&source), &p);
            *val = (slot & (ID | INSTALLED) != NONE).then_some(slot);
        });
    }
}

/// Next hops as a part of the route.
fn put_hops(m: &mut MsgBuf, hops: &[Rnh]) {
    let one = |m: &mut MsgBuf, r: &Rnh| {
        if let Some(gw) = r.gw {
            m.ip(libc::RTA_GATEWAY, gw);
        }
        nl::put_encap(m, nl::RTA_ENCAP_TYPE, nl::RTA_ENCAP, &r.encap);
    };
    if let [r @ Rnh { onlink: false, .. }] = hops {
        m.u32(libc::RTA_OIF, r.ifindex);
        return one(m, r);
    }
    m.nest(libc::RTA_MULTIPATH, |m| {
        for r in hops {
            // struct rtnexthop { u16 len; u8 flags; u8 weight - 1; int ifindex }
            let at = m.buf.len();
            m.buf.extend([0, 0, if r.onlink { nl::RTNH_F_ONLINK as u8 } else { 0 }, r.weight.max(1) - 1]);
            m.buf.extend(r.ifindex.to_ne_bytes());
            one(m, r);
            let len = (m.buf.len() - at) as u16;
            m.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        }
    });
}

/// How to understand that the kernel refused such a route.
pub(super) fn refusal(errno: i32) -> &'static str {
    if errno == libc::EINVAL { " (routes that depend on the source address need a kernel with CONFIG_IPV6_SUBTREES)" } else { "" }
}
