//! Segment routing over IPv6 (RFC 9352): the locator of this router, a segment
//! for the router itself and one for each neighbour.

use crate::engine::*;
use crate::tlv::*;
use igp::wire::{Rd, Wr};
use rib_api::{Locator, Prefix, SidAction, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

/// Neighbour and interface.
pub type Hop = (Ipv6Addr, u32);

/// Functions in use, by locator. Instances with the same locator have the same
/// segment for a neighbour.
///
/// They are taken from the end of the range for automatic ones, as BGP takes them
/// from its start and the RIB does not arbitrate.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Pool(BTreeMap<Prefix, BTreeMap<Hop, (u32, usize)>>);

impl Pool {
    fn take(&mut self, l: &Locator, h: Hop) -> Option<u32> {
        let m = self.0.entry(l.prefix).or_default();
        if let Some(x) = m.get_mut(&h) {
            x.1 += 1;
            return Some(x.0);
        }
        let used: BTreeSet<u32> = m.values().map(|x| x.0).collect();
        let (first, last) = range(l);
        let f = (first..=last).rev().find(|f| !used.contains(f))?;
        m.insert(h, (f, 1));
        Some(f)
    }

    fn give(&mut self, l: &Prefix, h: &Hop) {
        let Some(m) = self.0.get_mut(l) else { return };
        if let Some(x) = m.get_mut(h) {
            x.1 -= 1;
            if x.1 == 0 {
                m.remove(h);
            }
        }
        if m.is_empty() {
            self.0.remove(l);
        }
    }
}

/// Functions that may be chosen freely.
fn range(l: &Locator) -> (u32, u32) {
    if l.usid && l.node_len == 16 && l.func_len == 16 {
        // Above are those of the configuration.
        return (0xe000, 0xfdff);
    }
    (0x40, (1u64 << l.func_len.min(32)).saturating_sub(1).min(0xfeff) as u32)
}

fn address(p: &Prefix) -> Ipv6Addr {
    match p.addr() {
        IpAddr::V6(a) => a,
        IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
    }
}

fn segment(l: &Locator, func: u32) -> Option<Ipv6Addr> {
    let end = l.block_len as u32 + l.node_len as u32 + l.func_len as u32;
    let shift = 128u32.checked_sub(end)?;
    Some((u128::from(address(&l.prefix)) | (func as u128).checked_shl(shift)?).into())
}

#[derive(Default)]
pub struct Srv6 {
    /// All that are configured.
    pub locators: BTreeMap<String, Locator>,
    /// Ours, if in use.
    pub locator: Option<Locator>,
    pub hops: BTreeMap<Hop, Ipv6Addr>,
    pub pool: Arc<Mutex<Pool>>,
    /// Told to the RIB.
    pub sids: BTreeMap<Ipv6Addr, SidAction>,
}

impl Srv6 {
    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn release(&mut self, h: &Hop) {
        if let (Some(_), Some(l)) = (self.hops.remove(h), &self.locator) {
            self.pool().give(&l.prefix, h);
        }
    }
}

/// Length of the parts of a segment.
fn structure(b: &mut Vec<u8>, l: &Locator) {
    b.put(&[6, 1, 4, l.block_len, l.node_len, l.func_len, 0]);
}

impl Engine {
    pub fn set_locator(&mut self, name: &str, l: Option<Locator>) {
        match l {
            Some(l) => drop(self.srv6.locators.insert(name.into(), l)),
            None => drop(self.srv6.locators.remove(name)),
        }
        self.sr.check = true;
        // Something has to come due, or nothing happens.
        self.timers.set_min(T::Spf(0), self.now);
    }

    /// Give the functions back.
    pub(crate) fn stop_srv6(&mut self) {
        self.srv6.hops.keys().copied().collect::<Vec<_>>().iter().for_each(|h| self.srv6.release(h));
        self.srv6.locator = None;
    }

    /// Bring the segments in line with configuration, locators and neighbours.
    pub(crate) fn sync_srv6(&mut self) {
        let name = self.conf.srv6.as_ref().and_then(|c| c.locator.as_ref()).filter(|_| self.running() && self.vrf == VrfId::DEFAULT);
        let new = name.and_then(|n| self.srv6.locators.get(n)).cloned();
        let mut changed = new != self.srv6.locator;
        if changed {
            for h in self.srv6.hops.keys().copied().collect::<Vec<_>>() {
                self.srv6.release(&h);
            }
            self.srv6.locator = new;
        }
        let mut want: BTreeSet<Hop> = BTreeSet::new();
        for c in self.circuits.values().filter(|c| self.srv6.locator.is_some() && c.active()) {
            for a in c.adjs.values().filter(|a| a.up()) {
                if let Some(IpAddr::V6(gw)) = self.next_hop(c, a, true) {
                    want.insert((gw, c.ifindex));
                }
            }
        }
        for h in self.srv6.hops.keys().filter(|h| !want.contains(h)).copied().collect::<Vec<_>>() {
            self.srv6.release(&h);
            changed = true;
        }
        let mut sids = BTreeMap::new();
        if let Some(l) = &self.srv6.locator {
            sids.insert(address(&l.prefix), SidAction::End);
            for h in want {
                if self.srv6.hops.contains_key(&h) {
                    continue;
                }
                let func = self.srv6.pool().take(l, h);
                let Some(sid) = func.and_then(|f| segment(l, f)) else {
                    module_api::warn!("ISIS {}: no segment is left in locator {}", self.conf.tag, l.name);
                    continue;
                };
                self.srv6.hops.insert(h, sid);
                changed = true;
            }
        }
        sids.extend(self.srv6.hops.iter().map(|((gw, ifindex), s)| (*s, SidAction::EndX { gateway: IpAddr::V6(*gw), ifindex: *ifindex })));
        if sids != self.srv6.sids {
            self.srv6.sids = sids.clone();
            self.out.push(Out::Sids(sids));
        }
        if changed {
            self.changed(crate::conf::L12);
            self.sr.check = false;
        }
    }

    /// The locator TLV: its type, what it starts with, and our entry.
    pub(crate) fn locator_tlv(&self) -> Option<(u8, Vec<u8>, Vec<u8>)> {
        let l = self.srv6.locator.as_ref()?;
        let mut sid = vec![0];
        // End, or with micro-segments.
        sid.p16(if l.usid { 0x2b } else { 1 } + l.psp as u16);
        sid.put(&address(&l.prefix).octets());
        structure(&mut sid, l);
        let mut subs = vec![];
        put_tlv(&mut subs, 5, &sid);
        // Metric, flags and algorithm.
        let mut b = vec![0; 6];
        b.p8(l.prefix.len());
        put_prefix(&mut b, &l.prefix);
        b.p8(subs.len() as u8);
        b.put(&subs);
        Some((T_SRV6, self.conf.v6_mt().to_be_bytes().to_vec(), b))
    }

    /// The segment of a neighbour as a sub-TLV of the link to it.
    pub(crate) fn end_x(&self, c: &Circuit, a: &Adj) -> Option<(u8, Vec<u8>)> {
        let l = self.srv6.locator.as_ref()?;
        let IpAddr::V6(gw) = self.next_hop(c, a, true)? else { return None };
        let sid = self.srv6.hops.get(&(gw, c.ifindex))?;
        let lan = c.kind == Kind::Lan;
        let mut b = if lan { a.sys.to_vec() } else { vec![] };
        // Flags, algorithm and weight.
        b.put(&[0; 3]);
        b.p16(if l.usid { 0x34 } else { 5 });
        b.put(&sid.octets());
        structure(&mut b, l);
        Some((if lan { 44 } else { 43 }, b))
    }
}

/// Sub-TLVs of a link except the segments made by [`Engine::end_x`].
pub(crate) fn without(subs: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    Tlvs(subs).filter(|s| s.0 != 43 && s.0 != 44).for_each(|(t, v)| put_tlv(&mut b, t, v));
    b
}

/// The locators for the usual algorithm in a TLV: topology, prefix, metric,
/// whether it came from level 2, and what else is said of it.
pub fn locators(v: &[u8], mut f: impl FnMut(u16, Prefix, u32, bool, &[u8])) -> Option<()> {
    let mut r = Rd(v);
    let mt = r.u16()? & 0xfff;
    while !r.is_empty() {
        let (metric, flags, algo, len) = (r.u32()?, r.u8()?, r.u8()?, r.u8()?);
        if len > 128 {
            return None;
        }
        let mut a = [0; 16];
        let n = (len as usize).div_ceil(8);
        a[..n].copy_from_slice(r.take(n)?);
        let subs = r.u8()?;
        let subs = r.take(subs as usize)?;
        if algo == 0 {
            f(mt, Prefix::v6(u128::from_be_bytes(a), len), metric, flags & 0x80 != 0, subs);
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions() {
        let l = Locator { name: "a".into(), prefix: "fc00:0:1::/48".parse().unwrap(), block_len: 32, node_len: 16, func_len: 16, usid: true, psp: false };
        let mut p = Pool::default();
        let h = |i| (Ipv6Addr::LOCALHOST, i);
        assert_eq!([1, 2, 1].map(|i| p.take(&l, h(i))), [Some(0xfdff), Some(0xfdfe), Some(0xfdff)]);
        p.give(&l.prefix, &h(1));
        assert_eq!(p.take(&l, h(3)), Some(0xfdfd));
        p.give(&l.prefix, &h(1));
        assert_eq!(p.take(&l, h(4)), Some(0xfdff));
        assert_eq!(segment(&l, 0xfdff), Some("fc00:0:1:fdff::".parse().unwrap()));
        let l = Locator { block_len: 40, node_len: 24, prefix: "fc00:0:1:1::/64".parse().unwrap(), func_len: 8, usid: false, ..l };
        assert_eq!(p.take(&l, h(1)).and_then(|f| segment(&l, f)), Some("fc00:0:1:1:ff00::".parse().unwrap()));
    }
}
