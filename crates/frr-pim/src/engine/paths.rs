//! Static routes for the RPF check (`ip mroute PREFIX NEXTHOP`): which of their next
//! hops can be used, and BFD for their gateways.

use super::*;
use rib_api::Prefix;

/// How long a next hop stays when BFD starts anew, so that the session can come up again.
const HOLD: Ms = 5_000;

/// What BFD follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Path {
    pub gateway: IpAddr,
    pub local: IpAddr,
    /// 0 if the gateway can be routers away.
    pub ifindex: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathState {
    pub profile: Option<String>,
    pub usable: bool,
    /// When that ends, unless the session comes up.
    until: Ms,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathBfd {
    pub multihop: bool,
    pub source: Option<IpAddr>,
    pub profile: Option<String>,
}

impl Engine {
    /// Where to send for the next hop of a static route: itself, or for a gateway that
    /// is not next to us the way to it.
    fn mrib_hops(&self, h: &MribHop) -> Vec<NextHop> {
        let up = |i: u32| self.links.get(&i).is_some_and(|l| l.up);
        let found = |l: Option<&Link>, gateway| l.map_or(vec![], |l| vec![NextHop { gateway, ifindex: l.ifindex }]);
        let mut links = self.links.values().filter(|l| l.up);
        match h {
            MribHop::Interface(n) => found(links.find(|l| l.name == *n), None),
            MribHop::Gateway(g) => {
                let near = links.find(|l| l.addrs.iter().any(|(x, len, peer)| x != g && (Prefix::new(*x, *len).contains(*g) || *peer == Some(*g))));
                let far = || self.routes.get(g).and_then(|t| t.route.as_ref()).filter(|r| !r.connected);
                match near {
                    Some(l) => found(Some(l), Some(*g)),
                    None => far().map_or(vec![], |r| r.nexthops.iter().filter(|n| up(n.ifindex)).copied().collect()),
                }
            }
        }
    }

    /// The BFD session for a gateway; none if there is no address of ours for it yet.
    fn path(&self, gateway: IpAddr, hops: &[NextHop], b: &PathBfd) -> Option<Path> {
        let hop = hops.first()?;
        let local = b.source.or_else(|| {
            let l = &self.links.get(&hop.ifindex)?.addrs;
            let near = l.iter().find(|(a, len, _)| Prefix::new(*a, *len).contains(gateway));
            near.or(l.iter().find(|a| a.0.is_ipv4() == gateway.is_ipv4())).map(|a| a.0)
        })?;
        Some(Path { gateway, local, ifindex: if b.multihop { 0 } else { hop.ifindex } })
    }

    /// The best static route for multicast that works.
    pub(super) fn static_lookup(&self, a: IpAddr) -> Option<Route> {
        for len in (0..=if self.v6 { 128 } else { 32 }).rev() {
            let Some(hops) = self.conf.mrib.get(&Prefix::new(a, len)) else { continue };
            let mut l: Vec<(NextHop, u8, u32)> = vec![];
            for (h, via) in hops {
                let to = self.mrib_hops(h);
                if let (MribHop::Gateway(g), Some(b)) = (h, &via.bfd) {
                    if !self.path(*g, &to, b).and_then(|p| self.paths.get(&p)).is_some_and(|s| s.usable) {
                        continue;
                    }
                }
                l.extend(to.into_iter().map(|n| (n, via.distance, via.metric)));
            }
            if let Some(distance) = l.iter().map(|x| x.1).min() {
                l.retain(|x| x.1 == distance);
                return Some(Route { metric: l[0].2, nexthops: l.into_iter().map(|x| x.0).collect(), connected: false, distance, prefix_len: len, ..Route::default() });
            }
        }
        None
    }

    pub(super) fn gateways(&self) -> BTreeSet<IpAddr> {
        let of = |h: &MribHop| if let MribHop::Gateway(g) = h { Some(*g) } else { None };
        self.conf.mrib.values().flat_map(|h| h.keys()).filter_map(of).collect()
    }

    /// Follow the ways to gateways that are not next to us.
    pub(super) fn mrib_configured(&mut self) {
        let new = self.gateways();
        let old = std::mem::replace(&mut self.mrib_gateways, new.clone());
        new.difference(&old).for_each(|g| self.track(*g));
        old.difference(&new).for_each(|g| self.untrack(*g));
    }

    /// Start and stop BFD after the configuration, interfaces or routes have changed.
    pub(super) fn paths_sync(&mut self) {
        let mut want: BTreeMap<Path, Option<String>> = BTreeMap::new();
        for (h, via) in self.conf.mrib.values().flatten() {
            if let (MribHop::Gateway(g), Some(b)) = (h, &via.bfd) {
                if let Some(p) = self.path(*g, &self.mrib_hops(h), b) {
                    want.insert(p, b.profile.clone());
                }
            }
        }
        let gone: Vec<Path> = self.paths.keys().filter(|p| !want.contains_key(p)).copied().collect();
        for p in gone {
            self.paths.remove(&p);
            self.io.bfd_path(&p, None, false);
        }
        for (p, profile) in want {
            if self.paths.get(&p).is_none_or(|s| s.profile != profile) {
                self.io.bfd_path(&p, profile.as_deref(), true);
                self.paths.entry(p).or_default().profile = profile;
            }
        }
    }

    /// News from BFD: `Some(true)` the gateway answers, `Some(false)` it does not, `None`
    /// somebody has switched the session off, which tells nothing. `on_again`: it was off
    /// before.
    pub fn path_event(&mut self, p: &Path, up: Option<bool>, on_again: bool) {
        let end = self.now + HOLD;
        let Some(s) = self.paths.get_mut(p) else { return };
        let was = s.usable;
        match up {
            Some(true) => (s.usable, s.until) = (true, 0),
            None => {}
            Some(false) if s.usable && (on_again || s.until != 0) => {
                if s.until == 0 {
                    s.until = end;
                    self.at(end, Key::Paths);
                }
            }
            Some(false) => (s.usable, s.until) = (false, 0),
        }
        if self.paths[p].usable != was {
            self.all_changed = true;
            self.settle();
        }
    }

    /// BFD itself has started again, with all sessions down. That says nothing about the
    /// gateways.
    pub fn paths_restart(&mut self) {
        let end = self.now + HOLD;
        for s in self.paths.values_mut().filter(|s| s.usable) {
            s.until = end;
        }
        if !self.paths.is_empty() {
            self.at(end, Key::Paths);
        }
    }

    /// Queue the timers.
    pub(super) fn paths_arm(&mut self) {
        let all: Vec<Ms> = self.paths.values().map(|s| s.until).filter(|t| *t != 0).collect();
        all.into_iter().for_each(|t| self.at(t, Key::Paths));
    }

    pub(super) fn path_timer(&mut self) {
        let now = self.now;
        for s in self.paths.values_mut().filter(|s| s.until != 0 && s.until <= now) {
            (s.usable, s.until) = (false, 0);
            self.all_changed = true;
        }
    }
}
