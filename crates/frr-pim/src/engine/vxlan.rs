//! Multicast groups that carry the broadcast traffic of VXLAN networks. This
//! host is a source for each of them, whether it sends at the moment or not,
//! and takes part in the group through the interface `ipmr-lo`.

use super::*;

/// The device where packets for the tunnels are taken off.
pub(super) const DEVICE: &str = "ipmr-lo";
/// Null-Registers sent at the shorter interval, so that the RP learns at once.
const BURST: u8 = 10;
const SHORT: Ms = 1_000;
const PERIOD: Ms = 60_000;
/// How many are sent at a time.
const BATCH: usize = 500;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Tunnel {
    pub iif: Option<u8>,
    pub oif: Option<u8>,
    burst: u8,
    pub(super) at: Ms,
}

impl Engine {
    /// Our tunnel endpoint addresses and the groups they send to.
    pub fn vxlan_groups(&mut self, l: &BTreeSet<(IpAddr, IpAddr)>) {
        let any = self.any();
        let want: BTreeSet<(IpAddr, IpAddr)> = l.iter().copied().chain(l.iter().map(|x| (any, x.1))).filter(|x| x.1.is_multicast()).collect();
        let old: Vec<(IpAddr, IpAddr)> = self.vxlan.keys().filter(|k| !want.contains(k)).copied().collect();
        for (s, g) in old {
            let t = self.vxlan.remove(&(s, g)).expect("listed");
            if let Some(v) = t.oif {
                self.member(v, None, g, Member::None);
            }
            let end = self.now + self.conf.keep_alive as Ms * 1000;
            if let Some(x) = self.find_mut(s, g).filter(|x| x.kat == Ms::MAX) {
                x.kat = end;
                self.touch(s, g);
            }
        }
        for k in want {
            if self.vxlan.contains_key(&k) {
                continue;
            }
            self.vxlan.insert(k, Tunnel { burst: BURST, at: self.now, ..Tunnel::default() });
            if !k.0.is_unspecified() {
                self.sg(k.0, k.1).kat = Ms::MAX;
                self.touch(k.0, k.1);
            }
        }
        let dev: Vec<u32> = self.links.values().filter(|l| l.name == DEVICE).map(|l| l.ifindex).collect();
        dev.into_iter().for_each(|i| self.sync_vif(i));
        self.vxlan_sync();
        self.at(self.now, Key::Vxlan);
        self.settle();
    }

    /// The device needs no configuration.
    pub(super) fn implied_conf(&self, name: &str) -> Option<IfConfig> {
        (name == DEVICE && !self.vxlan.is_empty()).then(|| IfConfig { pim: true, passive: true, ..IfConfig::new(self.v6) })
    }

    /// Follow the interfaces.
    pub(super) fn vxlan_sync(&mut self) {
        if self.vxlan.is_empty() {
            return;
        }
        let dev = self.active().find(|x| x.link.name == DEVICE).map(|x| x.vif);
        for (s, g) in self.vxlan.keys().copied().collect::<Vec<_>>() {
            if s.is_unspecified() {
                let t = self.vxlan.get_mut(&(s, g)).expect("listed");
                if t.oif != dev {
                    t.oif = dev;
                    if let Some(v) = dev {
                        self.member(v, None, g, Member::Include);
                    }
                }
            } else {
                let iif = self.mlag_origin(s, g).or_else(|| self.active().find(|v| v.is_mine(s)).map(|v| v.vif));
                self.vxlan.get_mut(&(s, g)).expect("listed").iif = iif;
            }
        }
    }

    pub(super) fn vxlan_timer(&mut self) {
        let now = self.now;
        let due: Vec<(IpAddr, IpAddr)> = self.vxlan.iter().filter(|(k, t)| !k.0.is_unspecified() && t.at <= now).map(|x| *x.0).take(BATCH).collect();
        for (s, g) in due {
            // As long as the RP does not tell us to stop.
            let ready = self.find(s, g).is_some_and(|x| x.reg == Reg::Join) && self.groups.get(&g).is_some_and(|e| e.rpf.vif.is_some());
            if ready {
                self.send_null_register(s, g);
            }
            let t = self.vxlan.get_mut(&(s, g)).expect("listed");
            t.burst = if ready { t.burst.saturating_sub(1) } else { BURST };
            t.at = now + if t.burst > 0 { SHORT } else { PERIOD };
        }
        self.vxlan_arm(now + SHORT / 10);
    }

    /// Queue the timer, not before `earliest`.
    pub(super) fn vxlan_arm(&mut self, earliest: Ms) {
        if let Some(t) = self.vxlan.iter().filter(|x| !x.0 .0.is_unspecified()).map(|x| x.1.at).min() {
            self.at(t.max(earliest), Key::Vxlan);
        }
    }
}
