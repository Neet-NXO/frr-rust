//! What a previous run has left in the kernel stays until the protocols it is from are
//! complete again. Those that know when they are say so ([`RibClient::will_sweep`]).

use super::*;

/// For the last pieces of the configuration and for next hops to be resolved.
const SETTLE: Duration = Duration::from_secs(2);

pub(super) struct Restart {
    since: Instant,
    /// Where routes and the like from before are from: the kernel's number, and IPv6.
    left: BTreeSet<(u8, bool)>,
    /// Protocols that will say when they are complete, and how long to wait for it.
    limits: BTreeMap<Proto, Option<Duration>>,
    done: BTreeSet<Proto>,
    /// When the configuration has been read.
    read: Option<Instant>,
}

impl Restart {
    fn left_by(&self, p: Proto) -> bool {
        use Proto::*;
        match p {
            // From the configuration, or without routes.
            Kernel | Connected | Static | Table | Vrrp | Bfd | Mlag => false,
            // The kernel has one number for both.
            Ospf | Ospf6 => self.left.contains(&(rib::rtprot(p), p == Ospf6)),
            _ => [false, true].iter().any(|v6| self.left.contains(&(rib::rtprot(p), *v6))),
        }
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
        let mut bgp = self.filters.keep_old().iter().any(|t| !t.ends_with("frr_pbr"));
        let _ = net::dump_neighbors(&mut self.ctl, true, |n| bgp |= n.flags & nl::NTF_EXT_LEARNED != 0);
        if bgp {
            left.insert((rib::rtprot(Proto::Bgp), false));
        }
        self.restart = Some(Restart { since: now(), left, limits: BTreeMap::new(), done: BTreeSet::new(), read: None });
    }

    pub(super) fn left_behind(&mut self, routes: BTreeSet<(u8, bool)>) {
        if let Some(r) = &mut self.restart {
            r.left.extend(routes);
        }
    }

    pub(super) fn config_read(&mut self) {
        if let Some(r) = &mut self.restart {
            r.read.get_or_insert_with(now);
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
        let waiting = r.waiting();
        let longest = r.since + self.opt.graceful;
        let mut end = r.read.map_or(longest, |t| t + SETTLE);
        for p in &waiting {
            end = end.max(r.limits.get(p).copied().flatten().map_or(longest, |l| r.since + l));
        }
        if end <= now() {
            // The new routes have to be there first.
            let busy = self.net_dirty || self.in_flight > 0 || !self.rib.is_idle();
            if waiting.is_empty() && busy && now() < longest {
                end = longest;
            } else {
                if !r.left.is_empty() {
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
