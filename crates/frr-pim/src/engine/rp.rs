//! Which rendezvous point serves a group.

use super::*;
use rib_api::Prefix;

/// How many RPs group addresses may name, unless configured otherwise.
const EMBEDDED_RPS: u32 = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RpSource {
    /// Written into the address of an IPv6 group (RFC 3956).
    Embedded,
    Static,
    Bsr,
    AutoRp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpEntry {
    pub rp: IpAddr,
    pub range: RpRange,
    pub source: RpSource,
}

/// RPs learned from others.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RpSet {
    pub bsr: BTreeMap<Prefix, IpAddr>,
    /// RPs from group addresses, and how many groups use each.
    pub embedded: BTreeMap<IpAddr, u32>,
}

impl Engine {
    pub fn is_ssm(&self, g: IpAddr) -> bool {
        match (&self.conf.ssm_list, g) {
            (Some(l), _) => self.permits(l, g),
            (None, IpAddr::V4(g)) => g.octets()[0] == 232,
            (None, IpAddr::V6(g)) => g.segments()[0] & 0xfff0 == 0xff30 && g.segments()[1] == 0,
        }
    }

    pub fn kind_of(&self, g: IpAddr) -> Kind {
        if self.is_ssm(g) {
            Kind::Ssm
        } else if self.is_dense(g) {
            Kind::Dense
        } else {
            Kind::Asm
        }
    }

    pub fn rp_for(&self, g: IpAddr) -> Option<IpAddr> {
        self.rp_entry_for(g).map(|e| e.rp)
    }

    /// FF7x:0RLL:prefix:group, where the RP is prefix::R.
    fn embedded_rp(&self, g: IpAddr) -> Option<IpAddr> {
        let c = &self.conf.embedded;
        let IpAddr::V6(a) = g else { return None };
        let s = a.segments();
        if !c.on || s[0] & 0xfff0 != 0xff70 || s[1] >> 12 != 0 {
            return None;
        }
        let (id, len) = (s[1] >> 8 & 15, s[1] as u8);
        if id == 0 || len == 0 || len > 64 {
            return None;
        }
        if c.list.as_ref().is_some_and(|l| !self.permits(l, g)) {
            return None;
        }
        let net = Prefix::v6((u128::from(a) >> 32 & u64::MAX as u128) << 64, len);
        let IpAddr::V6(net) = net.addr() else { return None };
        let rp = IpAddr::V6(Ipv6Addr::from(u128::from(net) | id as u128));
        let full = self.rps.embedded.len() as u64 >= c.limit.unwrap_or(EMBEDDED_RPS) as u64;
        (!full || self.rps.embedded.contains_key(&rp)).then_some(rp)
    }

    /// The most specific range wins. At the same length, the configuration is
    /// preferred to what others say.
    pub fn rp_entry_for(&self, g: IpAddr) -> Option<RpEntry> {
        if let Some(rp) = self.embedded_rp(g) {
            return Some(RpEntry { rp, range: RpRange::Prefix(Prefix::host(g)), source: RpSource::Embedded });
        }
        let mut best: Option<(u8, RpSource, IpAddr, RpRange)> = None;
        let mut offer = |len: u8, source: RpSource, rp: IpAddr, range: RpRange| {
            let better = match &best {
                None => true,
                Some(b) => (len, std::cmp::Reverse(source), rp) > (b.0, std::cmp::Reverse(b.1), b.2),
            };
            if better {
                best = Some((len, source, rp, range));
            }
        };
        for (rp, range) in &self.conf.rps {
            match range {
                RpRange::Prefix(p) if p.contains(g) => offer(p.len(), RpSource::Static, *rp, range.clone()),
                RpRange::List(l) => {
                    if let Match::Permit(len) = self.filters.prefix_list(l, Prefix::host(g)) {
                        offer(len, RpSource::Static, *rp, range.clone());
                    }
                }
                _ => {}
            }
        }
        for (p, rp) in self.rps.bsr.iter().filter(|x| x.0.contains(g)) {
            offer(p.len(), RpSource::Bsr, *rp, RpRange::Prefix(*p));
        }
        for (rp, r) in &self.autorp.learned {
            if let Some(len) = autorp::covers(&r.ranges, g) {
                offer(len, RpSource::AutoRp, *rp, RpRange::Prefix(Prefix::new(g, len)));
            }
        }
        best.map(|(_, source, rp, range)| RpEntry { rp, range, source })
    }

    /// After a change to RPs, the SSM range, filters or addresses of ours.
    pub fn rps_changed(&mut self) {
        self.rps_changed = true;
    }

    pub(super) fn update_all_rps(&mut self) {
        let all: Vec<IpAddr> = self.groups.keys().copied().collect();
        all.into_iter().for_each(|g| self.update_rp(g));
    }

    pub(super) fn count_embedded(&mut self, old: Option<IpAddr>, new: Option<IpAddr>) {
        if let Some(n) = new {
            *self.rps.embedded.entry(n).or_default() += 1;
        }
        if let Some(o) = old {
            let n = self.rps.embedded.get_mut(&o).expect("counted");
            *n -= 1;
            if *n == 0 {
                self.rps.embedded.remove(&o);
            }
        }
    }

    fn blocked(&self, g: IpAddr) -> VifSet {
        let any = self.any();
        self.active().filter(|v| self.filtered(v.vif, any, g)).fold(0, |s, v| s | bit(v.vif))
    }

    pub(super) fn update_rp(&mut self, g: IpAddr) {
        let kind = self.kind_of(g);
        let entry = if kind == Kind::Asm { self.rp_entry_for(g) } else { None };
        let rp = entry.as_ref().map(|e| e.rp);
        let embedded = entry.is_some_and(|e| e.source == RpSource::Embedded);
        let me = rp.is_some_and(|r| self.is_me(r));
        let blocked = self.blocked(g);
        let Some(e) = self.groups.get_mut(&g) else { return };
        if e.embedded != embedded || embedded && e.rp != rp {
            let was = e.rp.filter(|_| e.embedded);
            e.embedded = embedded;
            self.count_embedded(was, rp.filter(|_| embedded));
        }
        let Some(e) = self.groups.get_mut(&g) else { return };
        let old = (e.kind, e.rp, e.rp_is_me, e.blocked);
        if old == (kind, rp, me, blocked) {
            return;
        }
        (e.kind, e.rp, e.rp_is_me, e.blocked) = (kind, rp, me, blocked);
        if old.1 != rp {
            // The new one knows nothing of our sources.
            for x in e.sources.values_mut().filter(|x| x.reg != Reg::NoInfo) {
                (x.reg, x.reg_at) = (Reg::Join, 0);
            }
            if let Some(r) = rp {
                self.track(r);
            }
            if let Some(r) = old.1 {
                self.untrack(r);
            }
        }
        let e = self.groups.get_mut(&g).expect("exists");
        e.mark_star(g, &mut self.dirty);
        e.sources.iter_mut().for_each(|(s, x)| x.mark(*s, g, &mut self.dirty));
    }
}
