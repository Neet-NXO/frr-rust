//! SRv6 segments of our own, and the service information that announces them
//! (RFC 9252).

use super::vpn::UNICAST;
use super::*;
use crate::config::SidConf;
use rib_api::{Locator, SidAction};
use serde::{Deserialize, Serialize};

/// Longest function that fits in a label.
const LABEL_BITS: u8 = 20;

/// What a segment looks up packets in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Dt {
    V4,
    V6,
    V46,
}

/// Its fields are a format: see `handover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sid {
    pub addr: Ipv6Addr,
    pub locator: Locator,
    func: u32,
    /// The function takes 32 bits, more than the locator says.
    wide: bool,
    dt: Dt,
    vrf: VrfId,
}

/// Service information for unicast routes of the default instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnicastSid {
    pub tlv: Vec<u8>,
    pub route_map: Option<String>,
}

/// Its fields are a format: see `handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub locators: BTreeMap<String, Locator>,
    /// By instance.
    pub sids: BTreeMap<(usize, Dt), Sid>,
    pub unicast: [Option<UnicastSid>; 2],
    /// Given to the RIB.
    known: BTreeSet<Ipv6Addr>,
}

fn put_bits(a: Ipv6Addr, at: u8, len: u8, v: u32) -> Ipv6Addr {
    if len == 0 {
        return a;
    }
    let shift = 128 - at as u32 - len as u32;
    let mask = (u128::MAX >> (128 - len as u32)) << shift;
    Ipv6Addr::from(u128::from(a) & !mask | (v as u128) << shift & mask)
}

fn get_bits(a: Ipv6Addr, at: u8, len: u8) -> u32 {
    if len == 0 {
        return 0;
    }
    (u128::from(a) >> (128 - at as u32 - len as u32) & (u128::MAX >> (128 - len as u32))) as u32
}

fn base(l: &Locator) -> Ipv6Addr {
    match l.prefix.addr() {
        IpAddr::V6(a) => a,
        IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
    }
}

fn offset(l: &Locator) -> u8 {
    l.block_len + l.node_len
}

/// Micro-segments with 16 bits each, which FRR calls f3216 and f4816.
fn standard_usid(l: &Locator) -> bool {
    l.usid && matches!(l.block_len, 32 | 48) && l.node_len == 16 && l.func_len == 16
}

/// First and last function to use on our own.
fn dynamic(l: &Locator) -> (u32, u32) {
    if standard_usid(l) {
        (0xe000, 0xfdff)
    } else {
        // Below are well-known functions (draft-ietf-spring-srv6-srh-compression).
        (0x40, (1u64 << l.func_len.min(32)).saturating_sub(1).min(0xfeff) as u32)
    }
}

impl Sid {
    fn new(l: &Locator, conf: &SidConf, dt: Dt, vrf: VrfId, taken: &dyn Fn(u32) -> bool) -> Option<Sid> {
        let at = offset(l);
        if l.func_len > 32 || at as u32 + l.func_len as u32 > 128 {
            return None;
        }
        let max = if l.func_len == 32 { u32::MAX } else { (1 << l.func_len) - 1 };
        let make = |func: u32| {
            let wide = standard_usid(l) && func > 0xffff;
            // A label below 16 has another meaning.
            let label = l.func_len > LABEL_BITS || func << (LABEL_BITS - l.func_len) >= 16;
            ((func <= max || wide) && (wide || label)).then(|| {
                let len = if wide { 32 } else { l.func_len };
                Sid { addr: put_bits(base(l), at, len, func), locator: l.clone(), func, wide, dt, vrf }
            })
        };
        match conf {
            SidConf::Index(n) => make(*n),
            SidConf::Auto => {
                let (a, b) = dynamic(l);
                (a..=b).find(|f| !taken(*f)).and_then(make)
            }
            SidConf::Explicit(a) => {
                if !l.prefix.contains(IpAddr::V6(*a)) {
                    return None;
                }
                // The part after the function may hold 16 more bits of it.
                let long = standard_usid(l) && get_bits(*a, at + 16, 16) != 0;
                let func = get_bits(*a, at, if long { 32 } else { l.func_len });
                make(func).map(|s| Sid { addr: *a, ..s })
            }
        }
    }

    fn still(&self, l: &Locator, conf: &SidConf, vrf: VrfId) -> bool {
        self.locator == *l
            && self.vrf == vrf
            && match conf {
                SidConf::Auto => true,
                SidConf::Index(n) => self.func == *n,
                SidConf::Explicit(a) => self.addr == *a,
            }
    }

    pub(super) fn action(&self) -> SidAction {
        match self.dt {
            Dt::V4 => SidAction::EndDt4(self.vrf),
            Dt::V6 => SidAction::EndDt6(self.vrf),
            Dt::V46 => SidAction::EndDt46(self.vrf),
        }
    }

    /// The TLV for the prefix SID attribute, and the label field that goes
    /// with it. With `transpose` the function is in the label if it fits.
    pub fn service(&self, transpose: bool) -> (Vec<u8>, u32) {
        let l = &self.locator;
        let func_len = if self.wide { 32 } else { l.func_len };
        let null = labels::field(rib_api::Labels::IMPLICIT_NULL);
        let (sid, label, (tl, to)) = if transpose && func_len <= LABEL_BITS {
            (base(l), labels::field(self.func << (LABEL_BITS - func_len)), (func_len, offset(l)))
        } else {
            (self.addr, null, (0, 0))
        };
        let behavior: u16 = match (self.dt, l.usid) {
            (Dt::V6, false) => 0x12,
            (Dt::V4, false) => 0x13,
            (Dt::V46, false) => 0x14,
            (Dt::V6, true) => 0x3e,
            (Dt::V4, true) => 0x3f,
            (Dt::V46, true) => 0x40,
        };
        // L3 service, SID information, SID structure.
        let mut v = vec![5, 0, 34, 0, 1, 0, 30, 0];
        v.extend(sid.octets());
        v.push(0);
        v.extend(behavior.to_be_bytes());
        v.extend([0, 1, 0, 6, l.block_len, l.node_len, func_len, 0, tl, to]);
        (v, label)
    }
}

impl Engine {
    pub(super) fn locator_of(&self, i: usize) -> Option<&Locator> {
        let default = self.insts.iter().find(|x| x.conf.vrf.is_none());
        let name = |x: &Inst| x.conf.srv6.locator.clone();
        let l = |n: String| self.srv6.locators.get(&n);
        name(&self.insts[i]).and_then(l).or_else(|| name(default?).and_then(l))
    }

    /// Are routes without a segment of no use, because `srv6-only` is on?
    pub(super) fn srv6_only(&self, i: usize) -> bool {
        let default = self.insts.iter().find(|x| x.conf.vrf.is_none());
        let me = &self.insts[i].conf.srv6;
        me.only && (me.locator.is_some() || default.is_some_and(|x| x.conf.srv6.locator.is_some()))
    }

    /// The segment for VPN routes of an instance.
    pub(super) fn vpn_sid(&self, i: usize, f: Family) -> Option<&Sid> {
        let v6 = f.afi_safi().0 == 2;
        let one = if v6 { Dt::V6 } else { Dt::V4 };
        let dt = match (&self.insts[i].conf.af[UNICAST[v6 as usize] as usize].vpn.sid, &self.insts[i].conf.srv6.sid) {
            (Some(_), _) => one,
            (None, Some(_)) => Dt::V46,
            _ => return None,
        };
        self.srv6.sids.get(&(i, dt))
    }

    pub(super) fn locator_event(&mut self, l: Locator) {
        self.srv6.locators.insert(l.name.clone(), l);
        self.ls.stale = true;
        self.mark();
        self.sync_sids();
        self.sync_leaks();
    }

    pub(super) fn locator_gone(&mut self, name: &str) {
        if self.srv6.locators.remove(name).is_some() {
            self.ls.stale = true;
            self.mark();
            self.sync_sids();
            self.sync_leaks();
        }
    }

    /// Bring our segments in line with configuration, locators and VRFs.
    pub(super) fn sync_sids(&mut self) {
        let mut want: BTreeMap<(usize, Dt), SidConf> = BTreeMap::new();
        for (i, x) in self.insts.iter().enumerate().filter(|x| x.1.vrf_ready) {
            if let Some(s) = &x.conf.srv6.sid {
                want.insert((i, Dt::V46), s.clone());
            }
            for (f, dt) in UNICAST.into_iter().zip([Dt::V4, Dt::V6]) {
                let af = &x.conf.af[f as usize];
                if let Some(s) = &af.vpn.sid {
                    want.insert((i, dt), s.clone());
                }
                if let Some(s) = &af.sid_export {
                    // The IPv4 statement counts if both want one segment.
                    want.entry((i, if s.dt46 { Dt::V46 } else { dt })).or_insert_with(|| s.sid.clone());
                }
            }
        }
        let mut old = std::mem::take(&mut self.srv6.sids);
        let mut new: BTreeMap<(usize, Dt), Sid> = BTreeMap::new();
        let mut order: Vec<_> = want.into_iter().collect();
        // What is configured comes before what can be chosen.
        order.sort_by_key(|(k, c)| (*c == SidConf::Auto, *k));
        for keep in [true, false] {
            for (k, c) in &order {
                if new.contains_key(k) {
                    continue;
                }
                let Some(l) = self.locator_of(k.0).cloned() else { continue };
                let vrf = self.insts[k.0].vrf;
                let sid = if keep {
                    old.get(k).filter(|s| s.still(&l, c, vrf) && !new.values().any(|x| x.addr == s.addr)).cloned()
                } else {
                    let taken = |f: u32| new.values().any(|s| s.locator == l && s.func == f);
                    let s = Sid::new(&l, c, k.1, vrf, &taken).filter(|s| !new.values().any(|x| x.addr == s.addr));
                    if s.is_none() {
                        module_api::info!("no segment in locator {} for {c:?}", l.name);
                    }
                    s
                };
                if let Some(s) = sid {
                    new.insert(*k, s);
                }
            }
        }
        if let Some(r) = &self.rib {
            old.retain(|k, s| new.get(k) != Some(s));
            for s in old.values().filter(|s| !new.values().any(|x| x.addr == s.addr)) {
                let _ = r.set_sid(s.addr, None);
            }
            for (k, s) in &new {
                if old.contains_key(k) || !self.srv6.known.contains(&s.addr) {
                    let _ = r.set_sid(s.addr, Some(s.action()));
                }
            }
            self.srv6.known = new.values().map(|s| s.addr).collect();
        }
        self.srv6.sids = new;
        self.sync_unicast_sids();
    }

    fn sync_unicast_sids(&mut self) {
        let Some(i) = self.insts.iter().position(|x| x.conf.vrf.is_none()) else { return };
        for (k, f) in UNICAST.into_iter().enumerate() {
            let new = self.insts[i].conf.af[f as usize].sid_export.as_ref().and_then(|c| {
                let dt = if c.dt46 { Dt::V46 } else { [Dt::V4, Dt::V6][k] };
                let s = self.srv6.sids.get(&(i, dt))?;
                Some(UnicastSid { tlv: s.service(false).0, route_map: c.route_map.clone() })
            });
            if self.srv6.unicast[k] == new {
                continue;
            }
            self.srv6.unicast[k] = new;
            if let Some(tab) = self.insts[i].tabs[f as usize].as_mut() {
                for g in tab.groups.iter_mut().filter(|g| g.p.srv6()) {
                    g.force_all = true;
                    g.mark_all();
                }
            }
        }
        self.mark();
    }

    pub(super) fn show_srv6(&self) -> String {
        let Some(d) = self.insts.iter().find(|x| x.conf.vrf.is_none()) else { return String::new() };
        let name = d.conf.srv6.locator.clone().unwrap_or_default();
        let mut o = format!("locator_name: {name}\n");
        if let Some(l) = self.srv6.locators.get(&name) {
            o += &format!(
                "  prefix: {}\n  block-length: {}\n  node-length: {}\n  func-length: {}\n  arg-length: 0\n",
                l.prefix, l.block_len, l.node_len, l.func_len
            );
        }
        o += "locator_chunks:\nfunctions:\n";
        for s in self.srv6.sids.values() {
            o += &format!("- sid: {}\n  locator: {}\n", s.addr, s.locator.name);
        }
        o += "bgps:\n";
        for (i, x) in self.insts.iter().enumerate() {
            let show = |on: bool, dt: Dt| {
                self.srv6.sids.get(&(i, dt)).filter(|_| on).map_or("(null)".to_string(), |s| s.addr.to_string())
            };
            let af = |f: Family| &x.conf.af[f as usize];
            let uni = |f: Family, dt: Dt| match &af(f).sid_export {
                Some(s) => show(true, if s.dt46 { Dt::V46 } else { dt }),
                None => show(false, dt),
            };
            o += &format!(
                "- name: {}\n  vpn_policy[AFI_IP].tovpn_sid: {}\n  vpn_policy[AFI_IP6].tovpn_sid: {}\n  per-vrf tovpn_sid: {}\n  srv6_unicast[AFI_IP].sid: {}\n  srv6_unicast[AFI_IP6].sid: {}\n",
                x.conf.vrf.as_deref().unwrap_or("default"),
                show(af(Family::V4Unicast).vpn.sid.is_some(), Dt::V4),
                show(af(Family::V6Unicast).vpn.sid.is_some(), Dt::V6),
                show(x.conf.srv6.sid.is_some(), Dt::V46),
                uni(Family::V4Unicast, Dt::V4),
                uni(Family::V6Unicast, Dt::V6),
            );
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(p: &str, block: u8, node: u8, func: u8, usid: bool) -> Locator {
        Locator { name: "L".into(), prefix: p.parse().unwrap(), block_len: block, node_len: node, func_len: func, usid, psp: false }
    }
    fn sid(l: &Locator, c: SidConf) -> Option<Sid> {
        Sid::new(l, &c, Dt::V4, VrfId(1), &|f| f == 0xe000)
    }

    #[test]
    fn addresses() {
        let u = loc("fc00:0:1::/48", 32, 16, 16, true);
        let a = |s: &str| Some(s.parse::<Ipv6Addr>().unwrap());
        assert_eq!(sid(&u, SidConf::Auto).map(|s| s.addr), a("fc00:0:1:e001::"));
        assert_eq!(sid(&u, SidConf::Index(0x1234)).map(|s| s.addr), a("fc00:0:1:1234::"));
        assert_eq!(sid(&u, SidConf::Index(0xfff7_0001)).map(|s| s.addr), a("fc00:0:1:fff7:1::"));
        let s = sid(&u, SidConf::Explicit("fc00:0:1:fe05::".parse().unwrap())).unwrap();
        assert_eq!((s.func, s.wide), (0xfe05, false));
        assert!(sid(&u, SidConf::Explicit("fc00:0:2:fe05::".parse().unwrap())).is_none());
        let c = loc("2001:db8:1:1::/64", 40, 24, 16, false);
        assert_eq!(sid(&c, SidConf::Auto).map(|s| s.addr), a("2001:db8:1:1:40::"));
        assert!(sid(&c, SidConf::Index(0x10000)).is_none());
        // Its label would be 0.
        assert!(sid(&c, SidConf::Index(0)).is_none());
    }

    #[test]
    fn service_information() {
        let u = loc("fc00:0:1::/48", 32, 16, 16, true);
        let s = sid(&u, SidConf::Index(0x1234)).unwrap();
        let (v, label) = s.service(true);
        assert_eq!((v.len(), label >> 4), (37, 0x12340));
        assert_eq!(v[8..24], "fc00:0:1::".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(v[24..], [0, 0, 0x3f, 0, 1, 0, 6, 32, 16, 16, 0, 16, 48]);
        let mut a = Attrs { label, ..Default::default() };
        a.set_other(0xc0, attr::PREFIX_SID, Some(&v));
        assert_eq!(attr::srv6_sid(&a), Some(s.addr));
        let (v, label) = s.service(false);
        assert_eq!((&v[8..24], label >> 4), (&s.addr.octets()[..], 3));
        // Too long for a label.
        let s = sid(&u, SidConf::Index(0xfff7_0001)).unwrap();
        let (v, label) = s.service(true);
        assert_eq!((label >> 4, v[33], v[35]), (3, 32, 0));
        a.label = label;
        a.set_other(0xc0, attr::PREFIX_SID, Some(&v));
        assert_eq!(attr::srv6_sid(&a), Some(s.addr));
    }
}
