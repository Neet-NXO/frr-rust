//! Reverse path forwarding: which neighbor leads to a source or RP.

use super::*;

/// The unicast route to an address, fully resolved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub nexthops: Vec<NextHop>,
    /// The address is on a subnet of ours.
    pub connected: bool,
    pub distance: u8,
    pub metric: u32,
    pub prefix_len: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NextHop {
    /// `None`: the address itself, on the link.
    pub gateway: Option<IpAddr>,
    pub ifindex: u32,
}

#[derive(Default)]
pub struct Tracked {
    pub users: u32,
    /// `None` until the RIB has answered.
    pub route: Option<Route>,
}

/// Where packets from an address should come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rpf {
    pub vif: Option<u8>,
    /// The PIM neighbor to send Joins to.
    pub neighbor: Option<IpAddr>,
    /// The next hop of the route, neighbor or not.
    pub gateway: Option<IpAddr>,
    pub connected: bool,
    pub distance: u8,
    pub metric: u32,
}

impl Rpf {
    pub fn set(&self) -> VifSet {
        self.vif.map_or(0, bit)
    }
}

impl Engine {
    pub(super) fn track(&mut self, a: IpAddr) {
        let t = self.routes.entry(a).or_default();
        t.users += 1;
        if t.users == 1 {
            self.io.track(a, true);
        }
    }
    pub(super) fn untrack(&mut self, a: IpAddr) {
        if let Some(t) = self.routes.get_mut(&a) {
            t.users -= 1;
            if t.users == 0 {
                self.routes.remove(&a);
                self.io.track(a, false);
            }
        }
    }

    /// The answer to [`Io::track`], and every change after that. Takes effect with
    /// the next [`Engine::settle`], so that many can be taken in together.
    pub fn route(&mut self, a: IpAddr, r: Route) {
        if let Some(t) = self.routes.get_mut(&a) {
            if t.route.as_ref() != Some(&r) {
                t.route = Some(r);
                self.routes_changed.insert(a);
            }
        }
    }
    pub fn tracked(&self) -> impl Iterator<Item = (&IpAddr, u32, Option<&Route>)> {
        self.routes.iter().map(|(a, t)| (a, t.users, t.route.as_ref()))
    }

    /// Find the way to `a`. With ECMP the group takes part in the choice; without,
    /// what is in use (`old`) stays in use for as long as it works.
    pub fn rpf(&self, a: IpAddr, group: IpAddr, old: &Rpf) -> Rpf {
        // Our own address: packets we send ourselves.
        if let Some(v) = self.active().find(|v| v.is_mine(a)) {
            return Rpf { vif: Some(v.vif), connected: true, ..Rpf::default() };
        }
        let Some(r) = self.routes.get(&a).and_then(|t| t.route.as_ref()) else {
            // Do not wait for the RIB if the source is next to us.
            let v = self.active().find(|v| v.on_link(a));
            return v.map_or(Rpf::default(), |v| Rpf { vif: Some(v.vif), neighbor: self.neighbor_with(v.vif, a), connected: true, ..Rpf::default() });
        };
        let mut good = vec![];
        let mut poor = None;
        for n in &r.nexthops {
            let Some(v) = self.vif_by_index(n.ifindex) else { continue };
            let direct = r.connected || v.on_link(a);
            let neighbor = match n.gateway {
                Some(g) => self.neighbor_with(v.vif, g),
                None if direct => self.neighbor_with(v.vif, a),
                // A route to an interface: whoever is there.
                None => v.neighbors.keys().next().copied(),
            };
            let x = Rpf { vif: Some(v.vif), neighbor, gateway: n.gateway, connected: direct, distance: r.distance, metric: r.metric };
            if neighbor.is_some() || direct {
                good.push(x);
            } else {
                poor.get_or_insert(x);
            }
        }
        if good.is_empty() {
            return poor.unwrap_or_default();
        }
        let used = good.iter().find(|x| x.vif == old.vif && x.gateway == old.gateway && x.neighbor == old.neighbor);
        if let (Some(u), false) = (used, self.conf.ecmp_rebalance) {
            return *u;
        }
        let i = if self.conf.ecmp || self.conf.ecmp_rebalance { ecmp_hash(a, group) as usize % good.len() } else { 0 };
        good[i]
    }

    /// After routes, neighbors or interfaces changed: mark the entries concerned.
    pub(super) fn scan_rpf(&mut self) {
        let all = std::mem::take(&mut self.all_changed);
        let changed = std::mem::take(&mut self.routes_changed);
        if !all && changed.is_empty() {
            return;
        }
        let dirty = &mut self.dirty;
        for (g, e) in &mut self.groups {
            if all || e.rp.is_some_and(|r| changed.contains(&r)) {
                e.mark_star(*g, dirty);
            }
            if all || changed.len() >= e.sources.len() {
                e.sources.iter_mut().filter(|s| all || changed.contains(s.0)).for_each(|(s, x)| x.mark(*s, *g, dirty));
            } else {
                for s in &changed {
                    if let Some(x) = e.sources.get_mut(s) {
                        x.mark(*s, *g, dirty);
                    }
                }
            }
        }
    }
}

fn ecmp_hash(a: IpAddr, g: IpAddr) -> u32 {
    let fold = |a| match a {
        IpAddr::V4(a) => u32::from(a) as u64,
        IpAddr::V6(a) => {
            let v = u128::from(a);
            v as u64 ^ (v >> 64) as u64
        }
    };
    let mut h = fold(a).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ fold(g);
    h = (h ^ h >> 32).wrapping_mul(0xd6e8_feb8_6659_fd93);
    (h >> 32) as u32
}
