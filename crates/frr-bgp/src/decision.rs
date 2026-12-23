//! The decision process (RFC 4271 section 9.1), in FRR's order.

use crate::config::Instance;
use crate::store::{AttrId, AttrStore, Entry};
use crate::table::*;
use crate::wire::{aspath, attr};
use std::cmp::Ordering;
use std::net::IpAddr;

/// What the decision process needs to know about the neighbour of a path.
#[derive(Clone, Copy, Debug)]
pub struct PeerInfo {
    pub ebgp: bool,
    pub confed: bool,
    /// External, but in our administrative domain.
    pub oad: bool,
    pub router_id: [u8; 4],
    pub addr: IpAddr,
}

pub const LOCAL_PEER: PeerInfo =
    PeerInfo { ebgp: false, confed: false, oad: false, router_id: [0; 4], addr: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) };

pub struct Ctx<'a> {
    pub conf: &'a Instance,
    pub store: &'a AttrStore,
    pub peers: &'a dyn Fn(u16) -> PeerInfo,
    /// (usable, IGP metric) of the next hop of a path from this neighbour.
    pub nexthop: &'a dyn Fn(&Path, &Entry, u16) -> (bool, u32),
    /// For a route leaked from another table: attributes and neighbour there.
    pub origin: &'a dyn Fn(&Path) -> Option<(AttrId, u16)>,
    /// Administrative distance of a path.
    pub distance: &'a dyn Fn(&Path) -> u8,
    /// iBGP multipath needs cluster lists of equal length.
    pub equal_cluster: bool,
    /// EVPN: properties of routes for MAC addresses.
    pub mac: Option<&'a dyn Fn(&attr::Attrs) -> Option<MacRank>>,
}

/// What decides between routes for a MAC address before anything else.
#[derive(Clone, Copy, Debug)]
pub struct MacRank {
    pub sticky: bool,
    /// Counts how often the address moved.
    pub seq: u32,
    pub esi: Option<[u8; 10]>,
    /// The segment is attached to this router as well.
    pub local_segment: bool,
    /// Only repeats what another router on the segment says.
    pub proxy: bool,
}

fn mac_order(a: (&Path, &attr::Attrs, MacRank), b: (&Path, &attr::Attrs, MacRank)) -> (Ordering, &'static str) {
    let (x, y) = (a.2, b.2);
    let same = x.esi.is_some() && x.esi == y.esi;
    let local = |p: &Path| p.peer == 0;
    let steps = [
        (y.sticky.cmp(&x.sticky), "Sticky MAC"),
        (if same { local(b.0).cmp(&local(a.0)) } else { Ordering::Equal }, "Local ES"),
        (y.seq.cmp(&x.seq), "MM Seq"),
        (if same && x.local_segment { x.proxy.cmp(&y.proxy) } else { Ordering::Equal }, "Non-proxy"),
        (a.1.nexthop.cmp(&b.1.nexthop), "MM Seq equal, lower next hop"),
    ];
    steps.into_iter().find(|s| s.0 != Ordering::Equal).unwrap_or((Ordering::Equal, ""))
}

#[derive(Clone, Copy)]
struct Cand<'a> {
    i: usize,
    p: &'a Path,
    e: &'a Entry,
    /// Entry whose AS path, origin and MED count, and the one with the
    /// attributes of the neighbour. They differ from `e` for leaked routes.
    m: &'a Entry,
    s: &'a Entry,
    /// Neighbour, 0 for routes from here.
    from: u16,
    peer: PeerInfo,
    metric: u32,
    current: bool,
}

/// Steps up to the IGP metric; `Equal` means the paths are multipath candidates.
fn major(cx: &Ctx, a: &Cand, b: &Cand) -> (Ordering, &'static str) {
    use Ordering::Equal;
    let c = cx.conf;
    // Higher is better for `hi`, lower for `lo`. `Less` = `a` is preferred.
    let hi = |x: u64, y: u64| y.cmp(&x);
    let lo = |x: u64, y: u64| x.cmp(&y);
    let (x, y) = (&a.e.attrs, &b.e.attrs);
    macro_rules! step {
        ($o:expr, $why:expr) => {
            let o = $o;
            if o != Equal {
                return (o, $why);
            }
        };
    }
    let llgr = |c: &Cand| (c.p.flags & P_LLGR != 0 || c.e.attrs.has_community(attr::C_LLGR_STALE)) as u64;
    if (a.p.flags | b.p.flags) & P_LLGR != 0 || !x.comm.is_empty() || !y.comm.is_empty() {
        step!(lo(llgr(a), llgr(b)), "LLGR stale");
    }
    if let Some(m) = cx.mac {
        if let (Some(p), Some(q)) = (m(x), m(y)) {
            let (o, why) = mac_order((a.p, x, p), (b.p, y, q));
            step!(o, why);
        }
    }
    let redist = |c: &Cand| c.p.peer == 0 && c.p.path_id == crate::engine::PID_REDIST;
    if redist(a) && b.from != 0 || redist(b) && a.from != 0 {
        step!(lo((cx.distance)(a.p) as u64, (cx.distance)(b.p) as u64), "Admin Distance");
    }
    step!(hi(x.weight as u64, y.weight as u64), "Weight");
    step!(hi(x.local_pref as u64, y.local_pref as u64), "Local Pref");
    // Routes leaked from another VRF do not count as locally originated.
    let local = |c: &Cand| (c.p.peer == 0 && (cx.mac.is_some() || c.p.path_id < crate::engine::PID_EXPORT)) as u64;
    step!(hi(local(a), local(b)), "Local Route");
    if c.aigp {
        if let (Some(g), Some(h)) = (x.x().aigp, y.x().aigp) {
            step!(lo(g.saturating_add(a.metric as u64), h.saturating_add(b.metric as u64)), "AIGP");
        }
    }
    let (x, y) = (&a.m.attrs, &b.m.attrs);
    if !c.aspath_ignore {
        let l = |c2: &Cand| {
            c2.m.path_len as u64 + if c.aspath_confed { aspath::confed_length(&c2.m.attrs.as_path) as u64 } else { 0 }
        };
        step!(lo(l(a), l(b)), "AS Path");
    }
    step!(lo(x.origin as u64, y.origin as u64), "Origin");
    if comparable_med(c, a, b) {
        let m = |t: &attr::Attrs| match (t.has(attr::F_MED), c.med_missing_worst) {
            (true, _) => t.med as u64,
            (false, true) => u32::MAX as u64,
            (false, false) => 0,
        };
        step!(lo(m(x), m(y)), "MED");
    }
    let ext = |c: &Cand| (c.peer.ebgp && !c.peer.oad && c.from != 0) as u64;
    if !c.peer_type_relax {
        step!(hi(ext(a), ext(b)), "Peer Type");
    }
    step!(lo(a.metric as u64, b.metric as u64), "IGP Metric");
    (Equal, "")
}

fn comparable_med(c: &Instance, a: &Cand, b: &Cand) -> bool {
    if c.always_compare_med {
        return true;
    }
    if a.m.neighbor_as != 0 && a.m.neighbor_as == b.m.neighbor_as {
        return true;
    }
    // Both originated inside this AS (or confederation).
    a.m.neighbor_as == 0 && b.m.neighbor_as == 0 && {
        let confed = |c: &Cand| aspath::confed_length(&c.m.attrs.as_path) > 0;
        if confed(a) || confed(b) { c.med_confed } else { true }
    }
}

fn minor(c: &Instance, a: &Cand, b: &Cand) -> (Ordering, &'static str) {
    use Ordering::*;
    if a.peer.ebgp && b.peer.ebgp && !c.compare_router_id && a.from != b.from {
        // Prefer the path already in use, to avoid flaps.
        if a.current {
            return (Less, "Older Path");
        }
        if b.current {
            return (Greater, "Older Path");
        }
    }
    let id = |c: &Cand| c.m.attrs.x().originator.unwrap_or(c.peer.router_id);
    let o = id(a).cmp(&id(b));
    if o != Equal {
        return (o, "Router ID");
    }
    let cl = |c: &Cand| c.s.attrs.x().cluster.len();
    let o = cl(a).cmp(&cl(b));
    if o != Equal {
        return (o, "Cluster length");
    }
    let o = a.peer.addr.cmp(&b.peer.addr);
    if o != Equal {
        return (o, "Neighbor IP");
    }
    (a.p.path_id.cmp(&b.p.path_id), "Path ID")
}

fn cmp(cx: &Ctx, a: &Cand, b: &Cand) -> (Ordering, &'static str) {
    let r = major(cx, a, b);
    if r.0 != Ordering::Equal { r } else { minor(cx.conf, a, b) }
}

pub struct Selection {
    pub best: Option<usize>,
    pub reason: &'static str,
}

/// Choose the best path. `multi` is filled with the indexes of additional
/// equal-cost paths (at most `max - 1`, best excluded).
pub fn select(cx: &Ctx, paths: &[Path], current: Option<usize>, max: (u16, u16), multi: &mut Vec<usize>) -> Selection {
    multi.clear();
    let c = cx.conf;
    let cand = |i: usize| -> Option<Cand> {
        let p = &paths[i];
        if p.flags & (P_FILTERED | P_DAMPED) != 0 {
            return None;
        }
        let e = cx.store.get(p.attr);
        let src = if p.peer == 0 && p.path_id >= crate::engine::PID_EXPORT { (cx.origin)(p) } else { None };
        let (s, from) = src.map_or((e, p.peer), |(a, peer)| (cx.store.get(a), peer));
        let (ok, metric) = if from == 0 { (true, 0) } else { (cx.nexthop)(p, s, from) };
        ok.then(|| Cand {
            i,
            p,
            e,
            m: if c.use_imported { e } else { s },
            s,
            from,
            peer: if from == 0 { LOCAL_PEER } else { (cx.peers)(from) },
            metric,
            current: current == Some(i),
        })
    };
    let mut reason = "First path received";
    let best = if c.deterministic_med && paths.len() > 2 {
        // Best of each neighbour AS first, then the best of those.
        let all: Vec<Cand> = (0..paths.len()).filter_map(cand).collect();
        let mut winners: Vec<Cand> = Vec::new();
        for x in &all {
            match winners.iter_mut().find(|w| w.m.neighbor_as == x.m.neighbor_as) {
                Some(w) => {
                    if cmp(cx, x, w).0 == Ordering::Less {
                        *w = *x;
                    }
                }
                None => winners.push(*x),
            }
        }
        winners.into_iter().reduce(|a, b| {
            let (o, r) = cmp(cx, &a, &b);
            reason = r;
            if o == Ordering::Greater { b } else { a }
        })
    } else {
        let mut best: Option<Cand> = None;
        for i in 0..paths.len() {
            let Some(x) = cand(i) else { continue };
            best = Some(match best {
                None => x,
                Some(b) => {
                    let (o, r) = cmp(cx, &x, &b);
                    reason = r;
                    if o == Ordering::Less { x } else { b }
                }
            });
        }
        best
    };
    let Some(b) = best else { return Selection { best: None, reason: "" } };
    let limit = if b.peer.ebgp { max.0 } else { max.1 };
    if limit > 1 && b.from != 0 && paths.len() > 1 {
        let mut eq: Vec<Cand> = (0..paths.len())
            .filter(|&i| i != b.i)
            .filter_map(cand)
            .filter(|x| {
                x.from != 0
                    && (c.peer_type_relax || x.peer.ebgp == b.peer.ebgp)
                    && major(cx, x, &b).0 == Ordering::Equal
                    && x.e.attrs.nexthop != b.e.attrs.nexthop
                    // Labeled and unlabeled paths do not mix.
                    && (x.s.attrs.label == 0) == (b.s.attrs.label == 0)
                    && (c.multipath_relax || c.aspath_ignore || same_path(x.m, b.m, b.peer.ebgp))
                    && (!cx.equal_cluster || b.peer.ebgp || x.s.attrs.x().cluster.len() == b.s.attrs.x().cluster.len())
            })
            .collect();
        eq.sort_by(|a, b| minor(c, a, b).0);
        let mut seen = vec![b.e.attrs.nexthop];
        for x in eq {
            if multi.len() + 1 >= limit as usize {
                break;
            }
            if !seen.contains(&x.e.attrs.nexthop) {
                seen.push(x.e.attrs.nexthop);
                multi.push(x.i);
            }
        }
    }
    Selection { best: Some(b.i), reason }
}

/// Without multipath-relax, iBGP paths need the same AS path; eBGP paths the
/// same neighbour AS and length.
fn same_path(a: &Entry, b: &Entry, ebgp: bool) -> bool {
    if ebgp {
        a.neighbor_as == b.neighbor_as && a.path_len == b.path_len
    } else {
        a.attrs.as_path == b.attrs.as_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Tree;
    use crate::wire::attr::*;

    struct T {
        s: AttrStore,
        conf: Instance,
        paths: Vec<Path>,
        metrics: Vec<(bool, u32)>,
    }

    impl T {
        fn new(extra: &str) -> T {
            let (c, _) = Tree::parse(&format!("router bgp 1\n{extra}")).unwrap().compile().unwrap();
            T { s: AttrStore::new(), conf: c.instances[0].clone(), paths: vec![], metrics: vec![(true, 0)] }
        }
        /// Peers 1-9 are eBGP, 10-19 iBGP; router id = peer number.
        fn add(&mut self, peer: u16, path: &[u32], f: impl FnOnce(&mut Attrs)) -> usize {
            let mut a = Attrs {
                origin: 0,
                as_path: aspath::from_seq(path),
                nexthop: IpAddr::V4([10, 0, 0, peer as u8].into()),
                flags: F_NEXTHOP,
                ..Default::default()
            };
            f(&mut a);
            let attr = self.s.intern_new(a);
            self.paths.push(Path { attr, path_id: 0, peer, flags: 0, time: 0 });
            self.metrics.push((true, 0));
            self.paths.len() - 1
        }
        fn run(&self, cur: Option<usize>, max: u16) -> (usize, &'static str, Vec<usize>) {
            let mut m = vec![];
            let peers = |p: u16| PeerInfo {
                oad: false,
                ebgp: p < 10,
                confed: false,
                router_id: [0, 0, 0, p as u8],
                addr: IpAddr::V4([10, 0, 0, p as u8].into()),
            };
            let base = self.paths.as_ptr() as usize;
            let nh = |p: &Path, _: &Entry, _: u16| self.metrics[(p as *const _ as usize - base) / 16 + 1];
            let cx = Ctx { conf: &self.conf, store: &self.s, peers: &peers, nexthop: &nh, origin: &|_| None, distance: &|_| 20, equal_cluster: false, mac: None };
            let s = select(&cx, &self.paths, cur, (max, max), &mut m);
            (s.best.unwrap_or(99), s.reason, m)
        }
    }

    fn pair(extra: &str, p: (u16, u16), paths: (&[u32], &[u32]), f: impl FnOnce(&mut Attrs), g: impl FnOnce(&mut Attrs)) -> (usize, &'static str) {
        let mut t = T::new(extra);
        t.add(p.0, paths.0, f);
        t.add(p.1, paths.1, g);
        let (b, r, _) = t.run(None, 1);
        // The result must not depend on the order of arrival.
        t.paths.swap(0, 1);
        assert_eq!(t.run(None, 1).0, 1 - b);
        (b, r)
    }

    #[test]
    fn every_step() {
        let e: &[u32] = &[5];
        let n = |_: &mut Attrs| ();
        assert_eq!(pair("", (1, 2), (e, e), n, |a| a.weight = 5), (1, "Weight"));
        assert_eq!(pair("", (1, 2), (e, e), n, |a| a.local_pref = 200), (1, "Local Pref"));
        assert_eq!(pair("", (1, 0), (e, &[]), n, n), (1, "Local Route"));
        assert_eq!(pair("", (1, 2), (&[5, 6], e), n, n), (1, "AS Path"));
        assert_eq!(pair("bgp bestpath as-path ignore", (1, 2), (&[5, 6], e), n, n).1, "Router ID");
        assert_eq!(pair("", (1, 2), (e, e), |a| a.origin = 2, n), (1, "Origin"));
        let med = |v| move |a: &mut Attrs| { a.med = v; a.flags |= F_MED };
        assert_eq!(pair("", (1, 2), (e, e), med(10), med(5)), (1, "MED"));
        assert_eq!(pair("", (1, 2), (e, &[6]), med(10), med(5)), (0, "Router ID"));
        assert_eq!(pair("bgp always-compare-med", (1, 2), (e, &[6]), med(10), med(5)), (1, "MED"));
        assert_eq!(pair("bgp bestpath med missing-as-worst", (1, 2), (e, e), n, med(5)), (1, "MED"));
        assert_eq!(pair("", (10, 2), (e, e), n, n), (1, "Peer Type"));
        assert_eq!(pair("", (12, 11), (e, e), n, n), (1, "Router ID"));
        assert_eq!(pair("", (12, 11), (e, e), |a| a.edit_extra(|x| x.originator = Some([0, 0, 0, 1])), n), (0, "Router ID"));
        assert_eq!(
            pair("bgp bestpath aigp", (12, 11), (e, e), |a| a.edit_extra(|x| x.aigp = Some(5)), |a| a.edit_extra(|x| x.aigp = Some(9))),
            (0, "AIGP")
        );
        assert_eq!(pair("", (1, 2), (e, e), |a| a.set_communities(vec![C_LLGR_STALE]), n), (1, "LLGR stale"));
    }

    #[test]
    fn nexthop_and_igp_metric() {
        let mut t = T::new("");
        t.add(11, &[5], |_| ());
        t.add(12, &[5], |_| ());
        t.metrics[1].1 = 20;
        t.metrics[2].1 = 10;
        assert_eq!((t.run(None, 1).0, t.run(None, 1).1), (1, "IGP Metric"));
        t.metrics[2].0 = false;
        assert_eq!(t.run(None, 1).0, 0);
        t.metrics[1].0 = false;
        assert_eq!(t.run(None, 1).0, 99);
    }

    #[test]
    fn older_external_path_is_kept() {
        let mut t = T::new("");
        t.add(2, &[5], |_| ());
        t.add(1, &[6], |_| ());
        assert_eq!(t.run(Some(0), 1).0, 0);
        assert_eq!(t.run(None, 1).0, 1);
        t.conf.compare_router_id = true;
        assert_eq!(t.run(Some(0), 1).0, 1);
    }

    #[test]
    fn deterministic_med() {
        // Classic order-dependent case.
        let mk = |x: &str| {
            let mut t = T::new(x);
            let med = |v| move |a: &mut Attrs| { a.med = v; a.flags |= F_MED };
            t.add(13, &[1], med(150));
            t.add(12, &[2], med(0));
            t.add(11, &[1], med(100));
            t
        };
        let mut t = mk("bgp deterministic-med");
        assert_eq!(t.run(None, 1).0, 2);
        t.paths.rotate_left(1);
        assert_eq!(t.run(None, 1).0, 1);
        t.paths.rotate_left(1);
        assert_eq!(t.run(None, 1).0, 0);
    }

    #[test]
    fn multipath() {
        let mut t = T::new("");
        t.add(1, &[5, 9], |_| ());
        t.add(2, &[5, 8], |_| ());
        t.add(3, &[6, 8], |_| ());
        t.add(4, &[5, 8, 7], |_| ());
        assert_eq!(t.run(None, 4), (0, "AS Path", vec![1]));
        t.conf.multipath_relax = true;
        assert_eq!(t.run(None, 4).2, vec![1, 2]);
        assert_eq!(t.run(None, 2).2, vec![1]);
        assert!(t.run(None, 1).2.is_empty());
    }
}
