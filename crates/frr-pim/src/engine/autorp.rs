//! Cisco's Auto-RP: candidate RPs announce themselves, a mapping agent collects
//! that and tells everybody. IPv4 only.

use super::*;
use crate::wire::autorp::{self, AutoRp};
use rib_api::Prefix;

const MAX_RPS: usize = 1024;

/// Groups of an RP; `true` excludes a range.
pub type Ranges = Vec<(Prefix, bool)>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnnouncedRp {
    pub ranges: Ranges,
    /// 0: never.
    pub expires: Ms,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoRpState {
    /// From the mapping agent: what is in use.
    pub learned: BTreeMap<IpAddr, AnnouncedRp>,
    /// Heard from candidates, if we are a mapping agent.
    pub heard: BTreeMap<IpAddr, AnnouncedRp>,
    /// What we have sent as mapping agent.
    pub sent: Vec<autorp::RpEntry>,
    pub agent: Option<IpAddr>,
    /// Not silenced by an agent with a higher address.
    pub active: bool,
    pub announce_at: Ms,
    pub discover_at: Ms,
    expire_at: Ms,
}

/// The most specific range decides. Its length, unless the group is excluded.
pub(super) fn covers(r: &Ranges, g: IpAddr) -> Option<u8> {
    let best = r.iter().filter(|x| x.0.contains(g)).max_by_key(|x| (x.0.len(), x.1))?;
    (!best.1).then_some(best.0.len())
}

impl Engine {
    /// The address of ours for this, if we shall be one.
    pub(super) fn mapping_agent(&self) -> Option<IpAddr> {
        self.conf.autorp.mapping.as_ref().and_then(|s| self.select_addr(s))
    }

    /// Follow the configuration, and that address.
    pub fn autorp_changed(&mut self) {
        let now = self.now;
        let c = &self.conf.autorp;
        let announce = !c.announce.is_empty();
        let agent = self.mapping_agent();
        if !c.discovery && !self.autorp.learned.is_empty() {
            self.autorp.learned.clear();
            self.rps_changed = true;
        }
        self.autorp.announce_at = if announce { now } else { 0 };
        if agent != self.autorp.agent {
            self.autorp.agent = agent;
            self.autorp.active = agent.is_some();
            self.autorp.discover_at = if agent.is_some() { now } else { 0 };
            if agent.is_none() {
                self.autorp.heard.clear();
                self.autorp.sent.clear();
            }
        }
        self.at(now, Key::AutoRp);
    }

    fn autorp_ranges(&self, list: &BTreeSet<RpRange>) -> Ranges {
        let mut l = vec![];
        for r in list {
            match r {
                RpRange::Prefix(p) => l.push((*p, false)),
                RpRange::List(n) => l.extend(self.filters.prefix_list_rules(n).into_iter().map(|(p, permit)| (p, !permit))),
            }
        }
        l.truncate(255);
        l
    }

    fn autorp_send(&mut self, src: IpAddr, dst: IpAddr, ttl: u8, m: &AutoRp) {
        let to: Vec<(u32, IpAddr)> = self.active().filter(|x| x.conf.pim && !x.conf.passive && !x.link.loopback).map(|x| (x.link.ifindex, x.addr)).collect();
        let b = m.encode();
        let mine = self.is_me(src);
        for (ifindex, addr) in to {
            self.io.send_autorp(ifindex, if mine { src } else { addr }, dst, ttl, &b);
        }
    }

    pub(super) fn autorp_timer(&mut self) {
        let now = self.now;
        let due = |t: Ms| t != 0 && t <= now;
        if due(self.autorp.expire_at) {
            let old = self.autorp.learned.len();
            self.autorp.learned.retain(|_, r| r.expires == 0 || r.expires > now);
            self.autorp.heard.retain(|_, r| r.expires == 0 || r.expires > now);
            self.rps_changed |= self.autorp.learned.len() != old;
        }
        if due(self.autorp.announce_at) {
            let c = self.conf.autorp.clone();
            self.autorp.announce_at = now + c.announce_interval as Ms * 1000;
            let holdtime = c.announce_holdtime.unwrap_or((c.announce_interval as u32 * 3).min(65535) as u16);
            let rps: Vec<_> = c.announce.iter().map(|(rp, l)| autorp::RpEntry { addr: *rp, groups: self.autorp_ranges(l) }).filter(|r| !r.groups.is_empty()).take(255).collect();
            // One message for each: agents may insist on the RP as its source.
            for rp in rps {
                let src = rp.addr;
                let m = AutoRp { discovery: false, holdtime, rps: vec![rp] };
                self.autorp_send(src, autorp::ANNOUNCE, c.announce_scope, &m);
                // Our own mapping agent does not hear what we send.
                if self.autorp.agent.is_some() {
                    self.autorp_announced(&m);
                }
            }
        }
        if due(self.autorp.discover_at) {
            let c = self.conf.autorp.clone();
            self.autorp.active = true;
            self.autorp.discover_at = now + c.discovery_interval as Ms * 1000;
            let rps = self.resolve();
            let src = self.autorp.agent.expect("there is a time only with an address");
            self.autorp.sent = rps.clone();
            for chunk in split(rps) {
                let m = AutoRp { discovery: true, holdtime: c.discovery_holdtime, rps: chunk };
                self.autorp_send(src, autorp::DISCOVERY, c.discovery_scope, &m);
                if c.discovery {
                    self.autorp_learned(&m);
                }
            }
        }
        self.autorp_arm();
    }

    pub(super) fn autorp_arm(&mut self) {
        let a = &mut self.autorp;
        a.expire_at = a.learned.values().chain(a.heard.values()).map(|r| r.expires).filter(|t| *t != 0).min().unwrap_or(0);
        let t = [a.expire_at, a.announce_at, a.discover_at].into_iter().filter(|t| *t != 0).min();
        if let Some(t) = t {
            self.at(t, Key::AutoRp);
        }
    }

    /// One RP for each range: the highest address. Ranges inside another of the
    /// same RP are left out.
    fn resolve(&self) -> Vec<autorp::RpEntry> {
        let mut best: BTreeMap<(u8, Prefix, bool), IpAddr> = BTreeMap::new();
        for (rp, r) in &self.autorp.heard {
            for (p, neg) in &r.ranges {
                let b = best.entry((p.len(), *p, *neg)).or_insert(*rp);
                *b = (*b).max(*rp);
            }
        }
        let mut out: BTreeMap<IpAddr, Ranges> = BTreeMap::new();
        for ((_, p, neg), rp) in best {
            let l = out.entry(rp).or_default();
            // An exclusion in between makes a difference.
            let inside = l.iter().filter(|x| x.0.contains(p.addr())).max_by_key(|x| x.0.len());
            if inside.is_none_or(|x| x.1 != neg) {
                l.push((p, neg));
            }
        }
        out.into_iter().map(|(addr, mut groups)| {
            groups.truncate(255);
            autorp::RpEntry { addr, groups }
        }).collect()
    }

    /// From UDP port 496.
    pub fn autorp_packet(&mut self, ifindex: u32, src: IpAddr, data: &[u8]) {
        if self.vif_by_index(ifindex).is_none_or(|x| !x.conf.pim || x.conf.passive) || self.is_me(src) {
            return;
        }
        let Some(m) = AutoRp::decode(data) else { return };
        if m.discovery {
            if self.autorp.agent.is_some_and(|a| a < src) {
                // A better mapping agent.
                self.autorp.active = false;
                self.autorp.sent.clear();
                self.autorp.discover_at = self.now + self.conf.autorp.discovery_interval as Ms * 3000;
            }
            if self.conf.autorp.discovery {
                self.autorp_learned(&m);
            }
        } else if self.autorp.agent.is_some() {
            self.autorp_announced(&m);
        }
        self.autorp_arm();
        self.settle();
    }

    fn autorp_announced(&mut self, m: &AutoRp) {
        let expires = if m.holdtime == 0 { 0 } else { self.now + m.holdtime as Ms * 1000 };
        for r in m.rps.iter().filter(|r| !r.groups.is_empty()) {
            if self.autorp.heard.len() < MAX_RPS || self.autorp.heard.contains_key(&r.addr) {
                self.autorp.heard.insert(r.addr, AnnouncedRp { ranges: r.groups.clone(), expires });
            }
        }
    }

    fn autorp_learned(&mut self, m: &AutoRp) {
        let expires = if m.holdtime == 0 { 0 } else { self.now + m.holdtime as Ms * 1000 };
        for r in m.rps.iter().filter(|r| !r.groups.is_empty()) {
            let old = self.autorp.learned.get(&r.addr);
            if old.is_none() && self.autorp.learned.len() >= MAX_RPS {
                continue;
            }
            self.rps_changed |= old.is_none_or(|o| o.ranges != r.groups);
            self.autorp.learned.insert(r.addr, AnnouncedRp { ranges: r.groups.clone(), expires });
        }
    }
}

/// Into messages that fit into a packet.
fn split(rps: Vec<autorp::RpEntry>) -> Vec<Vec<autorp::RpEntry>> {
    let mut out = vec![vec![]];
    let mut len = 0;
    for r in rps {
        let n = 6 + 6 * r.groups.len();
        if len > 0 && len + n > 1400 {
            out.push(vec![]);
            len = 0;
        }
        len += n;
        out.last_mut().expect("not empty").push(r);
    }
    out
}
