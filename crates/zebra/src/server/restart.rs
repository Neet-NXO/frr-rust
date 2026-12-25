//! What a previous run has left in the kernel goes as soon as the rules of this one are
//! complete and what is configured has been written. With [`Options::graceful`] it stays
//! until the protocols it is from are complete again. Those that know when they are say so
//! ([`RibClient::will_sweep`]).

use super::*;

/// For the last pieces of the configuration and for next hops to be resolved.
const SETTLE: Duration = Duration::from_secs(2);
/// For static routes, so that they take the place of the old ones without a gap.
const WRITE: Duration = Duration::from_secs(5);
/// For BGP to connect after all have their configuration, with some to spare.
const CONNECT: Duration = Duration::from_secs(5);

pub(super) struct Restart {
    since: Instant,
    /// Where routes and the like from before are from: the kernel's number, and IPv6.
    left: BTreeSet<(u8, bool)>,
    /// Filters or addresses that look as if they were from BGP. Those of MLAG do too.
    maybe_bgp: bool,
    /// Protocols that will say when they are complete, and how long to wait for it.
    limits: BTreeMap<Proto, Option<Duration>>,
    done: BTreeSet<Proto>,
}

impl Restart {
    fn left_by(&self, p: Proto) -> bool {
        use Proto::*;
        match p {
            // From the configuration, or without routes.
            Kernel | Connected | Static | Table | Vrrp | Bfd | Mlag => false,
            // The kernel has one number for both.
            Ospf | Ospf6 => self.left.contains(&(rib::rtprot(p), p == Ospf6)),
            Bgp if self.maybe_bgp => true,
            _ => [false, true].iter().any(|v6| self.left.contains(&(rib::rtprot(p), *v6))),
        }
    }

    fn has_left_anything(&self) -> bool {
        self.maybe_bgp || !self.left.is_empty()
    }

    fn waiting(&self) -> Vec<Proto> {
        Proto::ALL.into_iter().filter(|p| !self.done.contains(p) && (self.limits.contains_key(p) || self.left_by(*p))).collect()
    }
}

impl Server {
    /// To be called at first, before anything is written. The routes follow with `left_behind`.
    pub(super) fn begin_restart(&mut self) {
        let mut left = BTreeSet::new();
        // Not all kernels have MPLS.
        let _ = self.ctl.dump(libc::RTM_GETROUTE, &[nl::AF_MPLS, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], |_| {}, |m| {
            left.extend(net::parse_label_route(m.body).filter(|l| rib::is_our_rtprot(l.1)).map(|l| (l.1, false)));
        });
        // Policy routing is all in the configuration. The others need BGP.
        let old = self.filters.keep_old(&[filter::EVPN[0], filter::EVPN[1], filter::FLOWS]);
        if old.contains(&filter::FLOWS) {
            self.keep_old_flows();
        }
        let mut maybe_bgp = !old.is_empty();
        let _ = net::dump_neighbors(&mut self.ctl, true, |n| maybe_bgp |= n.flags & nl::NTF_EXT_LEARNED != 0);
        self.restart = Some(Restart { since: now(), left, maybe_bgp, limits: BTreeMap::new(), done: BTreeSet::new() });
    }

    pub(super) fn left_behind(&mut self, routes: BTreeSet<(u8, bool)>) {
        if let Some(r) = &mut self.restart {
            r.left.extend(routes);
        }
    }

    pub(super) fn will_sweep(&mut self, p: Proto, limit: Option<Duration>) {
        if let Some(r) = &mut self.restart {
            r.limits.insert(p, limit);
        }
    }

    /// `p` is complete, or it has gone for good.
    pub(super) fn restart_done(&mut self, p: Proto) {
        if let Some(r) = &mut self.restart {
            r.done.insert(p);
        }
    }

    /// When to remove what is left, as far as is known now.
    pub(super) fn restart_timer(&mut self) {
        let Some(r) = &self.restart else { return };
        if self.opt.graceful.is_zero() {
            let Some(open) = self.rules.open else { return self.sweep_at = None };
            let busy = self.net_dirty || self.in_flight > 0 || !self.rib.is_idle();
            let end = open + WRITE;
            self.sweep_at = Some(if busy && end > now() { end } else { now() });
            if self.sweep_at <= Some(now()) {
                if r.has_left_anything() {
                    crate::log!("removing the routes of the previous run");
                }
                self.restart = None;
            }
            return;
        }
        let mut waiting = r.waiting();
        let longest = r.since + self.opt.graceful;
        let mut end = self.rules.loaded.map_or(longest, |t| t + SETTLE);
        // There is no BGP if it has not connected by now. Its routes would be a sign of trouble.
        if let Some(t) = self.rules.all_loaded.filter(|_| !r.left.iter().any(|l| l.0 == rib::rtprot(Proto::Bgp)) && !self.has_bgp()) {
            waiting.retain(|p| *p != Proto::Bgp);
            end = end.max(t + CONNECT);
        }
        for p in &waiting {
            end = end.max(r.limits.get(p).copied().flatten().map_or(longest, |l| r.since + l));
        }
        if end <= now() {
            // The new routes have to be there first.
            let busy = self.net_dirty || self.in_flight > 0 || !self.rib.is_idle();
            if waiting.is_empty() && busy && now() < longest {
                end = longest;
            } else {
                if r.has_left_anything() {
                    let names: Vec<&str> = waiting.iter().map(|p| p.name()).collect();
                    let more = if names.is_empty() { String::new() } else { format!(", without waiting any longer for {}", names.join(", ")) };
                    crate::log!("removing what is left of the previous run after {} s{more}", r.since.elapsed().as_secs());
                }
                self.restart = None;
            }
        }
        self.sweep_at = Some(end);
    }
}
