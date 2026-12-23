//! Which rendezvous point serves a group.

use super::*;
use rib_api::Prefix;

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
#[derive(Default)]
pub struct RpSet {
    pub bsr: BTreeMap<Prefix, IpAddr>,
    pub autorp: BTreeMap<Prefix, IpAddr>,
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
        if self.is_ssm(g) { Kind::Ssm } else { Kind::Asm }
    }

    pub fn rp_for(&self, g: IpAddr) -> Option<IpAddr> {
        self.rp_entry_for(g).map(|e| e.rp)
    }

    /// The most specific range wins. At the same length, the configuration is
    /// preferred to what others say.
    pub fn rp_entry_for(&self, g: IpAddr) -> Option<RpEntry> {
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
        for (set, source) in [(&self.rps.bsr, RpSource::Bsr), (&self.rps.autorp, RpSource::AutoRp)] {
            for (p, rp) in set.iter().filter(|x| x.0.contains(g)) {
                offer(p.len(), source, *rp, RpRange::Prefix(*p));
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

    fn blocked(&self, g: IpAddr) -> VifSet {
        let any = self.any();
        self.active().filter(|v| self.filtered(v.vif, any, g)).fold(0, |s, v| s | bit(v.vif))
    }

    pub(super) fn update_rp(&mut self, g: IpAddr) {
        let kind = self.kind_of(g);
        let rp = if kind == Kind::Asm { self.rp_for(g) } else { None };
        let me = rp.is_some_and(|r| self.is_me(r));
        let blocked = self.blocked(g);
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
