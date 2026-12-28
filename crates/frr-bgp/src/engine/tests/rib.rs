//! The interface to the routing information base.

use super::*;
use rib_api::{InterfaceAddr, InterfaceInfo, NextHopStatus, Proto, RedistributedRoute, RibClosed, Subscription, VrfInfo};

#[derive(Default)]
pub(super) struct Mock {
    /// Routes there were at each sweep.
    swept: Mutex<Vec<usize>>,
    /// How long the RIB is to wait for that.
    limits: Mutex<Vec<u64>>,
    pub(super) labels: Mutex<BTreeMap<u32, String>>,
    pub(super) sids: Mutex<BTreeMap<std::net::Ipv6Addr, String>>,
    /// Calls to allocate, reserve and release labels.
    pub(super) ranges: Mutex<Vec<String>>,
    fib: Mutex<BTreeMap<(u32, String), String>>,
    tracked: Mutex<Vec<(u32, IpAddr, u32)>>,
    pub(super) sub: Mutex<Option<Subscription>>,
    advertise: Mutex<Vec<u32>>,
    /// Hosts, tunnel endpoints and segments of EVPN.
    pub(super) evpn: Mutex<BTreeMap<String, String>>,
    pub(super) flows: Mutex<BTreeMap<u32, Vec<rib_api::FlowRule>>>,
    /// The order in which rules and routes came.
    pub(super) order: Mutex<Vec<String>>,
}

fn hops(g: &rib_api::NextHopGroup) -> String {
    let h: Vec<String> = g.nexthops().iter().map(|n| match n.gateway {
        Some(g) => {
            let mut s = g.to_string();
            if n.ifindex > 0 {
                s += &format!("%{}", n.ifindex);
            }
            if n.weight > 1 {
                s += &format!("*{}", n.weight);
            }
            if let Some(v) = n.vrf {
                s += &format!("@{}", v.0);
            }
            if n.color > 0 {
                s += &format!(" color {}", n.color);
            }
            if let rib_api::Encap::Vxlan { vni, router_mac } = &n.encap {
                s += &format!("/vni {vni} {}", nlri::octets(router_mac));
            }
            if let rib_api::Encap::Mpls(l) = &n.encap {
                s += &format!("/{:?}", l.as_slice());
            }
            s
        }
        None => match &n.encap {
            rib_api::Encap::Srv6(s) => format!("seg6 {:?}{}", s.as_slice(), if s.is_reduced() { " reduced" } else { "" }),
            _ => "blackhole".into(),
        },
    }).collect();
    h.join(",")
}

impl RibClient for Mock {
    fn allocate_labels(&self, n: u32) -> Result<(), RibClosed> {
        self.ranges.lock().unwrap().push(format!("allocate {n}"));
        Ok(())
    }
    fn reserve_labels(&self, a: u32, n: u32) -> Result<(), RibClosed> {
        self.ranges.lock().unwrap().push(format!("reserve {a}+{n}"));
        Ok(())
    }
    fn release_labels(&self, a: u32, n: u32) -> Result<(), RibClosed> {
        self.ranges.lock().unwrap().push(format!("release {a}+{n}"));
        Ok(())
    }
    fn set_labels(&self, l: Vec<(u32, Option<rib_api::LabelAction>)>) -> Result<(), RibClosed> {
        let mut m = self.labels.lock().unwrap();
        for (l, a) in l {
            match a {
                None => m.remove(&l),
                Some(rib_api::LabelAction::PopToVrf(v)) => m.insert(l, format!("vrf {}", v.0)),
                Some(rib_api::LabelAction::Forward(g)) => m.insert(l, hops(&g)),
            };
        }
        Ok(())
    }
    fn set_sid(&self, sid: std::net::Ipv6Addr, a: Option<rib_api::SidAction>) -> Result<(), RibClosed> {
        let mut m = self.sids.lock().unwrap();
        match a {
            Some(a) => m.insert(sid, format!("{a:?}")),
            None => m.remove(&sid),
        };
        Ok(())
    }
    fn set_flood(&self, vni: u32, vtep: IpAddr, on: bool) -> Result<(), RibClosed> {
        self.evpn(format!("{vni} flood {vtep}"), on.then(String::new));
        Ok(())
    }
    fn set_remote_mac(&self, vni: u32, mac: rib_api::Mac, ip: Option<IpAddr>, r: Option<rib_api::RemoteMac>) -> Result<(), RibClosed> {
        let ip = ip.map_or(String::new(), |i| format!(" {i}"));
        self.evpn(format!("{vni} {}{ip}", nlri::octets(&mac)), r.map(|r| {
            let to = match r.dest {
                rib_api::MacDest::Vtep(a) => a.to_string(),
                rib_api::MacDest::Segment(e) => format!("es {}", e[9]),
            };
            let f = [(r.flags.sticky, " sticky"), (r.flags.gateway, " gateway"), (r.flags.router, " router"), (r.flags.proxy, " proxy")];
            format!("{to} seq {}{}", r.seq, f.iter().filter(|x| x.0).map(|x| x.1).collect::<String>())
        }));
        Ok(())
    }
    fn set_es_vteps(&self, esi: rib_api::Esi, v: Vec<IpAddr>) -> Result<(), RibClosed> {
        self.evpn(format!("es {}", esi[9]), (!v.is_empty()).then(|| format!("{v:?}")));
        Ok(())
    }
    fn set_es_df(&self, esi: rib_api::Esi, df: bool) -> Result<(), RibClosed> {
        self.evpn(format!("es {} df", esi[9]), Some(df.to_string()));
        Ok(())
    }
    fn set_flows(&self, vrf: VrfId, r: Vec<rib_api::FlowRule>) -> Result<(), RibClosed> {
        self.order.lock().unwrap().push(format!("{} rules", r.len()));
        self.flows.lock().unwrap().insert(vrf.0, r);
        Ok(())
    }
    fn flows_complete(&self) -> Result<(), RibClosed> {
        self.order.lock().unwrap().push("complete".into());
        Ok(())
    }
    fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
        let mut f = self.fib.lock().unwrap();
        for o in b.ops() {
            let k = (b.vrf.0, o.prefix.to_string());
            self.order.lock().unwrap().push(format!("{}{}", if o.attrs.is_some() { "+" } else { "-" }, k.1));
            match o.attrs {
                Some(a) => {
                    let a = &b.all_attrs()[a.index()];
                    f.insert(k, format!("{} [{}/{}]{}", hops(&a.group), a.distance, a.metric, if a.group.underlay_weights { " weights" } else if a.group.recursive { " recursive" } else { "" }));
                }
                None => assert!(f.remove(&k).is_some(), "withdrawing a route that is not installed: {k:?}"),
            }
        }
        Ok(())
    }
    fn sweep(&self) -> Result<(), RibClosed> {
        self.swept.lock().unwrap().push(self.fib.lock().unwrap().len());
        Ok(())
    }
    fn will_sweep(&self, limit: Option<Duration>) -> Result<(), RibClosed> {
        self.limits.lock().unwrap().push(limit.unwrap().as_secs());
        Ok(())
    }
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed> {
        *self.sub.lock().unwrap() = Some(s);
        Ok(())
    }
    fn track_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed> {
        self.track_colored(vrf, addr, 0)
    }
    fn untrack_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed> {
        self.untrack_colored(vrf, addr, 0)
    }
    fn track_colored(&self, vrf: VrfId, addr: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.tracked.lock().unwrap().push((vrf.0, addr, color));
        Ok(())
    }
    fn untrack_colored(&self, vrf: VrfId, addr: IpAddr, color: u32) -> Result<(), RibClosed> {
        let mut t = self.tracked.lock().unwrap();
        let i = t.iter().position(|x| *x == (vrf.0, addr, color)).expect("was tracked");
        t.remove(i);
        Ok(())
    }
    fn set_advertise(&self, i: u32, on: bool) -> Result<(), RibClosed> {
        let mut a = self.advertise.lock().unwrap();
        a.retain(|x| *x != i);
        if on {
            a.push(i);
        }
        Ok(())
    }
    fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
        self.fib.lock().unwrap().clear();
        Ok(())
    }
}

impl Mock {
    fn evpn(&self, k: String, v: Option<String>) {
        let mut m = self.evpn.lock().unwrap();
        match v {
            Some(v) => m.insert(k, v),
            None => Some(m.remove(&k).unwrap_or_else(|| panic!("{k} was not there"))),
        };
    }
    /// What it was told about EVPN: "key=value" lines.
    pub(super) fn overlay(&self) -> String {
        self.evpn.lock().unwrap().iter().map(|(k, v)| format!("{k}={v}\n")).collect()
    }
    /// BGP has ended.
    pub(super) fn assert_released(&self) {
        assert!(self.tracked.lock().unwrap().is_empty(), "next hops are still tracked");
        assert!(self.advertise.lock().unwrap().is_empty());
    }
    pub(super) fn get(&self, vrf: u32, p: &str) -> String {
        self.fib.lock().unwrap().get(&(vrf, p.into())).cloned().unwrap_or("-".into())
    }
}

pub(super) fn nh(n: &mut Net, vrf: u32, a: u8, reachable: bool, connected: bool, metric: u32) {
    n.e.handle(Event::Rib(RibEvent::NextHop(NextHopStatus { vrf: VrfId(vrf), addr: ip(a), reachable, connected, metric, ifindexes: vec![], color: 0, labels: Default::default(), nexthops: vec![], distance: 110, prefix: None, gateways: vec![], learned: None })));
    n.run();
}

pub(super) fn start(peers: &[u8], more: &str) -> (Net, Arc<Mock>) {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m.clone()), &conf(peers, more));
    for p in peers {
        n.up(*p);
    }
    n.run();
    (n, m)
}

impl Mock {
    /// All that it knows and has to keep.
    fn state(&self, e: &Engine) -> Vec<String> {
        let mut s = vec![];
        let there = |v: u32| v == 0 || e.vrfs.values().any(|x| x.id.0 == v);
        // With a VRF its routes are gone.
        s.extend(self.fib.lock().unwrap().iter().filter(|r| there(r.0 .0)).map(|(k, v)| format!("route {k:?} {v}")));
        s.extend(self.labels.lock().unwrap().iter().map(|(k, v)| format!("label {k} {v}")));
        s.extend(self.sids.lock().unwrap().iter().map(|(k, v)| format!("segment {k} {v}")));
        // Nobody forwards into a segment without being told to.
        s.extend(self.evpn.lock().unwrap().iter().map(|(k, v)| format!("evpn {k} {v}")).filter(|l| !l.ends_with("df false")));
        s.extend(self.flows.lock().unwrap().iter().filter(|f| !f.1.is_empty()).map(|(k, v)| format!("flows {k} {v:?}")));
        let mut t: Vec<_> = self.tracked.lock().unwrap().iter().map(|t| format!("next hop {t:?}")).collect();
        t.extend(self.advertise.lock().unwrap().iter().map(|i| format!("advertise {i}")));
        t.sort();
        s.extend(t);
        s.push(format!("{:?}", self.sub.lock().unwrap()));
        s
    }
}

/// For [`Mock::end`].
pub(super) struct Before {
    state: Vec<String>,
    calls: [usize; 4],
}

impl Mock {
    fn calls(&self) -> [usize; 4] {
        [self.order.lock().unwrap().len(), self.ranges.lock().unwrap().len(), self.swept.lock().unwrap().len(), self.limits.lock().unwrap().len()]
    }
    /// Another connection of BGP: what belongs to the old one goes away.
    pub(super) fn begin(&self, e: &Engine) -> Before {
        let b = Before { state: self.state(e), calls: self.calls() };
        self.tracked.lock().unwrap().clear();
        *self.sub.lock().unwrap() = None;
        b
    }
    /// It wants to know the same, and has said nothing.
    pub(super) fn end(&self, e: &Engine, b: Before) {
        assert_eq!(b.state.join("\n"), self.state(e).join("\n"));
        assert_eq!(b.calls, self.calls());
    }
}

impl Net {
    /// The RIB restarts and knows nothing any more.
    pub(super) fn replace_rib(&mut self) -> Option<Arc<Mock>> {
        let old = self.rib.take()?;
        let new = Arc::new(Mock::default());
        self.rib = Some(new.clone());
        self.e.handle(Event::RibService(new.clone()));
        self.run();
        assert_eq!(new.state(&self.e).join("\n"), old.state(&self.e).join("\n"));
        Some(new)
    }
}

const P: &str = "10.1.0.0/16";

#[test]
fn installs_best_paths() {
    let (mut n, m) = start(&[11, 12, 2], "");
    n.send(11, P, "path=65011,1 med=6");
    assert_eq!(m.get(0, P), "-", "next hop unresolved");
    assert_eq!(n.adv(12, P), "-");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(m.get(0, P), "10.0.0.11 [20/6]");
    assert_ne!(n.adv(12, P), "-");
    n.send(2, P, "lp=300 nh=10.0.0.50");
    nh(&mut n, 0, 50, true, false, 10);
    assert_eq!(m.get(0, P), "10.0.0.50 [200/0] recursive");
    // The next hop goes away: back to the other path.
    nh(&mut n, 0, 50, false, false, 0);
    assert_eq!(m.get(0, P), "10.0.0.11 [20/6]");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n distance bgp 30 150 160");
    assert_eq!(m.get(0, P), "10.0.0.11 [30/6]");
    n.lost(11);
    assert_eq!(m.get(0, P), "-");
    n.finish();
}

#[test]
fn single_hop_ebgp_needs_connected_next_hop() {
    let (mut n, m) = start(&[11], "");
    n.send(11, P, "nh=10.0.0.77");
    nh(&mut n, 0, 77, true, false, 3);
    assert_eq!(m.get(0, P), "-");
    n.conf("router bgp 65000\n neighbor 10.0.0.11 ebgp-multihop 4");
    n.up(11);
    n.send(11, P, "nh=10.0.0.77");
    nh(&mut n, 0, 77, true, false, 3);
    assert_eq!(m.get(0, P), "10.0.0.77 [20/0] recursive");
    n.finish();
}

#[test]
fn igp_metric_and_ecmp() {
    let (mut n, m) = start(&[2, 3, 4], " address-family ipv4 unicast\n maximum-paths ibgp 4\n");
    for p in [2, 3, 4] {
        n.send(p, P, "path=9");
    }
    nh(&mut n, 0, 2, true, false, 20);
    nh(&mut n, 0, 3, true, false, 10);
    nh(&mut n, 0, 4, true, false, 10);
    assert_eq!(n.best(P), "3");
    assert_eq!(m.get(0, P), "10.0.0.3,10.0.0.4 [200/0] recursive");
    nh(&mut n, 0, 2, true, false, 10);
    assert_eq!(m.get(0, P).matches("10.0.0.").count(), 3);
    n.withdraw(3, P);
    assert_eq!(m.get(0, P).matches("10.0.0.").count(), 2);
    // Those of the routes to the next hops count, but not in addition to own ones.
    n.conf("router bgp 65000\n use-underlays-nexthop-weight");
    assert!(m.get(0, P).ends_with(" weights"), "{}", m.get(0, P));
    // Link bandwidth (1:2) gives weights.
    n.send(2, P, "path=9 ecomm=4004000049742400");
    n.send(4, P, "path=9 ecomm=4004000049f42400");
    let r = m.get(0, P);
    assert!(r.contains("10.0.0.2*50") && r.contains("10.0.0.4*100") && !r.contains("weights"), "{r}");
    n.send(2, P, "path=9");
    n.send(4, P, "path=9");
    assert!(m.get(0, P).ends_with(" weights"), "{}", m.get(0, P));
    n.conf("router bgp 65000\n no use-underlays-nexthop-weight");
    assert!(m.get(0, P).ends_with(" recursive"), "{}", m.get(0, P));
    n.finish();
}

fn redist(n: &mut Net, vrf: u32, p: &str, proto: Proto, metric: Option<u32>) {
    let prefix: rib_api::Prefix = p.parse().unwrap();
    let route = metric.map(|m| RouteAttrs::new(NextHopGroup::gateway(ip(200)), 1).metric(m));
    n.e.handle(Event::Rib(RibEvent::Redistribute { vrf: VrfId(vrf), routes: vec![RedistributedRoute { prefix, proto, route }] }));
    n.run();
}

#[test]
fn redistribution_and_import_check() {
    let (mut n, m) = start(&[11, 2], "
 address-family ipv4 unicast
  network 192.0.2.0/24
  redistribute static metric 77
  redistribute connected route-map C
ip prefix-list C seq 5 permit 172.16.0.0/12 le 32
route-map C permit 10
 match ip address prefix-list C
 set community 1:1
");
    let s = m.sub.lock().unwrap().clone().unwrap();
    assert!(s.interfaces && s.vrfs && s.redistribute.contains(&Proto::Static) && s.redistribute.contains(&Proto::Connected));
    assert_eq!(n.adv(11, "192.0.2.0/24"), "-", "not in the RIB");
    redist(&mut n, 0, "192.0.2.0/24", Proto::Ospf, Some(5));
    assert_eq!(n.adv(11, "192.0.2.0/24"), "nh=10.0.0.1 path=65000 med=5");
    redist(&mut n, 0, "10.7.0.0/16", Proto::Static, Some(5));
    assert_eq!(n.adv(2, "10.7.0.0/16"), "nh=10.0.0.1 path= origin=2 med=77 lp=100");
    redist(&mut n, 0, "10.8.0.0/16", Proto::Connected, Some(0));
    redist(&mut n, 0, "172.16.1.0/24", Proto::Connected, Some(0));
    assert_eq!((n.adv(11, "10.8.0.0/16"), n.adv(11, "172.16.1.0/24").contains("comm=1:1")), ("-", true));
    assert_eq!(m.get(0, "10.7.0.0/16"), "-", "redistributed routes are not installed again");
    redist(&mut n, 0, "192.0.2.0/24", Proto::Ospf, None);
    redist(&mut n, 0, "10.7.0.0/16", Proto::Static, None);
    assert_eq!((n.adv(11, "192.0.2.0/24"), n.adv(11, "10.7.0.0/16")), ("-", "-"));
    n.conf("router bgp 65000\n no bgp network import-check\n address-family ipv4 unicast\n no redistribute connected");
    assert_ne!(n.adv(11, "192.0.2.0/24"), "-");
    assert_eq!(n.adv(11, "172.16.1.0/24"), "-");
    n.finish();
}

#[test]
fn aggregate_installs_a_blackhole() {
    let (mut n, m) = start(&[11], " address-family ipv4 unicast\n aggregate-address 10.0.0.0/8\n");
    n.send(11, P, "");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(m.get(0, "10.0.0.0/8"), "blackhole [200/0]");
    n.withdraw(11, P);
    assert_eq!(m.get(0, "10.0.0.0/8"), "-");
    n.finish();
}

#[test]
fn suppress_fib_pending() {
    let (mut n, m) = start(&[11, 12], " bgp suppress-fib-pending 0\n");
    nh(&mut n, 0, 11, true, true, 0);
    n.send(11, P, "");
    nh(&mut n, 0, 11, true, true, 0);
    assert_ne!(m.get(0, P), "-");
    assert_eq!(n.adv(12, P), "-");
    n.e.handle(Event::Rib(RibEvent::FibResult { vrf: VrfId(0), installed: vec![P.parse().unwrap()], failed: vec![] }));
    n.run();
    assert_ne!(n.adv(12, P), "-");
    n.finish();
    // Switched on later: the RIB says nothing about what it has got before.
    let (mut n, _m) = start(&[11, 12], "");
    n.send(11, P, "");
    nh(&mut n, 0, 11, true, true, 0);
    assert_ne!(n.adv(12, P), "-");
    n.conf(&conf(&[11, 12], " bgp suppress-fib-pending 0\n"));
    assert_ne!(n.adv(12, P), "-");
    n.send(11, "20.0.0.0/8", "");
    assert_eq!(n.adv(12, "20.0.0.0/8"), "-");
    n.finish();
}

fn iface(n: &mut Net, up: bool) {
    link(n, 3, "eth0", &["10.0.0.1/24", "fd00::1/64", "fe80::1/64"], up);
}

#[test]
fn interfaces_next_hops_and_failover() {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m.clone()), &conf(&[11, 12, 2], " address-family ipv6 unicast\n neighbor 10.0.0.12 activate\n network 2001:db8::/32\n exit-address-family\n no bgp network import-check\n"));
    iface(&mut n, true);
    for p in [11, 12, 2] {
        n.up(p);
    }
    n.run();
    // Third-party next hop on the shared subnet, real IPv6 next hop.
    n.send(11, P, "");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(n.adv(12, P), "nh=10.0.0.11 path=65000,65011");
    assert_eq!(n.adv(12, "2001:db8::/32"), "nh=fd00::1 path=65000 med=0");
    // Another address: only what has our next hop in it is sent again.
    for x in [11, 12, 2] {
        n.log(x);
    }
    link(&mut n, 3, "eth0", &["10.0.0.1/24", "fd00::2/64", "fe80::1/64"], true);
    assert_eq!(n.adv(12, "2001:db8::/32"), "nh=fd00::2 path=65000 med=0");
    assert_eq!([11, 12, 2].map(|x| n.log(x).len()), [0, 1, 0]);
    // Interface down: external sessions end at once, internal ones stay.
    iface(&mut n, false);
    assert!(n.sims[&12].closed.is_none());
    assert!(n.e.peer(n.sims[&11].id).sess.is_none() && n.e.peer(n.sims[&12].id).sess.is_none());
    assert!(n.e.peer(n.sims[&2].id).sess.is_some());
    assert_eq!(m.get(0, P), "-");
    n.finish();
}

/// On a shared link an IPv6 route has the global and the link-local address as next hop. A
/// default route once had room for only one of them, and every neighbour refused the message.
#[test]
fn a_default_route_with_both_next_hops() {
    let conf = "router bgp 65000\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n no bgp network import-check\n neighbor fd00::c remote-as 65012\n neighbor fd00::2 remote-as 65000\n address-family ipv6 unicast\n  neighbor fd00::c activate\n  neighbor fd00::c default-originate\n  neighbor fd00::2 activate\n  neighbor fd00::2 default-originate\n  network 2001:db8::/32\n";
    let mut n = Net::new(Some(Arc::new(Mock::default())), conf);
    iface(&mut n, true);
    let addr = |s: &str| SocketAddr::new(s.parse().unwrap(), 179);
    for (p, a) in [(12, "fd00::c"), (2, "fd00::2")] {
        let id = n.e.by_addr[&(0, a.parse().unwrap())];
        n.up_on(p, id, addr("fd00::1"), addr(a), |_| {});
    }
    n.run();
    for (p, rest) in [(12, "path=65000"), (2, "path=")] {
        let a = n.adv(p, "::/0");
        assert!(a.starts_with(&format!("nh=fd00::1 {rest} med=0")), "{a}");
        assert_eq!(n.adv(p, "2001:db8::/32"), a);
    }
    n.finish();
}

/// Sessions of a view run in the default VRF, its next hops are not looked up, and its routes
/// stay with BGP.
#[test]
fn views_need_no_vrf() {
    let m = Arc::new(Mock::default());
    let view = "router bgp 65000 view V\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n neighbor D peer-group\n neighbor D remote-as external\n bgp listen range 10.0.0.16/28 peer-group D\n address-family ipv4 unicast\n  network 192.0.2.0/24\n";
    let mut n = Net::new(Some(m.clone()), view);
    n.up(11);
    n.up(12);
    n.send(11, P, "comm=65011:1");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011 comm=65011:1");
    assert_eq!(n.adv(12, "192.0.2.0/24"), "nh=10.0.0.1 path=65000 med=0");
    assert_eq!(m.get(0, P), "-");
    assert!(m.tracked.lock().unwrap().is_empty());
    assert!(n.cmd("show bgp view V neighbors 10.0.0.12 advertised-routes detail").contains("Community: 65011:1"));
    assert!(n.cmd("show bgp vrfs").contains("VIEW"));
    // An incoming session comes to the default VRF.
    let (reply, _rx) = tokio::sync::oneshot::channel();
    n.e.handle(Event::Dynamic { inst: None, addr: ip(17), reply });
    n.up_with(17, |o| o.asn = 65017);
    n.run();
    assert_ne!(n.adv(17, P), "-");
    // The same name as a VRF of the kernel, which does not matter.
    n.e.handle(Event::Rib(RibEvent::Vrf(VrfInfo { id: VrfId(7), name: "V".into(), table: 100, router_id: None })));
    n.e.handle(Event::Rib(RibEvent::VrfGone { id: VrfId(7), name: "V".into() }));
    n.run();
    assert!(n.sims.values().all(|s| s.closed.is_none()));
    for bad in ["rd vpn export 65000:1", "import vrf RED", "label vpn export auto", "rt vpn both 65000:1"] {
        let e = n.e.configure(&format!("router bgp 65000 view W\n address-family ipv4 unicast\n  {bad}")).unwrap_err();
        assert!(e.contains("takes no part in VPNs"), "{bad}: {e}");
    }
    assert!(n.e.configure("router bgp 65000 view V\nrouter bgp 65000 vrf V").unwrap_err().contains("a VRF and a view of the same name"));
    n.finish();
}

#[test]
fn a_session_before_its_interface() {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m), &conf(&[11], " address-family ipv6 unicast\n neighbor 10.0.0.11 activate\n network 2001:db8::/32\n exit-address-family\n no bgp network import-check\n"));
    n.up(11);
    n.run();
    assert_eq!(n.adv(11, "2001:db8::/32"), "nh=::ffff:10.0.0.1 path=65000 med=0");
    iface(&mut n, true);
    assert_eq!(n.adv(11, "2001:db8::/32"), "nh=fd00::1 path=65000 med=0");
    iface(&mut n, false);
    assert!(n.e.peer(n.sims[&11].id).sess.is_none());
    n.finish();
}

#[test]
fn vrf_instances_follow_the_kernel() {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m.clone()), "router bgp 65000 vrf RED\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n neighbor 10.0.0.11 remote-as 65011\n neighbor D peer-group\n neighbor D remote-as external\n bgp listen range 10.0.0.16/28 peer-group D\n");
    assert!(n.started.is_empty(), "waits for the VRF to exist");
    let vrf = |id| RibEvent::Vrf(VrfInfo { id: VrfId(id), name: "RED".into(), table: 100, router_id: None });
    n.e.handle(Event::Rib(vrf(7)));
    n.up(11);
    n.send(11, P, "");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!(m.get(7, P), "10.0.0.11 [20/0]");
    let (reply, _rx) = tokio::sync::oneshot::channel();
    n.e.handle(Event::Dynamic { inst: Some("RED".into()), addr: ip(17), reply });
    n.up_with(17, |o| o.asn = 65017);
    n.e.handle(Event::Rib(RibEvent::VrfGone { id: VrfId(7), name: "RED".into() }));
    n.run();
    assert!(n.started.is_empty());
    assert!([11, 17].iter().all(|x| n.sims[x].closed.as_ref().unwrap().code == 6));
    n.finish();
}

pub(super) fn link(n: &mut Net, ifindex: u32, name: &str, addrs: &[&str], up: bool) {
    link_in(n, 0, ifindex, name, addrs, up);
}

pub(super) fn link_info(vrf: u32, ifindex: u32, name: &str, addrs: &[&str], up: bool) -> InterfaceInfo {
    InterfaceInfo {
        ifindex,
        name: name.into(),
        vrf: VrfId(vrf),
        mtu: 1500,
        mac: vec![],
        kind: String::new(),
        parent: 0,
        speed: None,
        broadcast: true,
        pointopoint: false,
        multicast: true,
        admin_up: true,
        oper_up: up,
        loopback: false,
        addrs: addrs
            .iter()
            .map(|a| {
                let (a, len) = a.split_once('/').unwrap();
                InterfaceAddr { addr: a.parse().unwrap(), len: len.parse().unwrap(), peer: None }
            })
            .collect(),
    }
}

pub(super) fn link_in(n: &mut Net, vrf: u32, ifindex: u32, name: &str, addrs: &[&str], up: bool) {
    n.e.handle(Event::Rib(RibEvent::Interface(link_info(vrf, ifindex, name, addrs, up))));
    n.run();
}

fn router(n: &mut Net, ifindex: u32, addr: &str, up: bool) {
    n.e.handle(Event::Rib(RibEvent::RouterNeighbor { ifindex, addr: addr.parse().unwrap(), mac: None, up }));
    n.run();
}

#[test]
fn unnumbered_neighbours() {
    use std::net::SocketAddrV6;
    let (mut n, m) = start(&[11], "
 neighbor eth1 interface remote-as external
 neighbor eth2 interface v6only remote-as external
 neighbor eth3 interface remote-as external
 address-family ipv6 unicast
  neighbor eth1 activate
");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(n.started.len(), 1);
    assert!(m.advertise.lock().unwrap().is_empty());
    // The same link-local addresses on both links.
    link(&mut n, 5, "eth1", &["fe80::1/64"], true);
    link(&mut n, 6, "eth2", &["10.9.0.0/31", "fe80::1/64"], true);
    link(&mut n, 7, "eth3", &["10.9.1.2/30", "fe80::1/64"], true);
    assert_eq!(*m.advertise.lock().unwrap(), [5, 6, 7]);
    // Only eth3 may use its /30.
    assert_eq!(n.started.len(), 2);
    let by_name = |n: &Net, s: &str| n.e.by_addr[&(0, crate::config::unnumbered_id(s))];
    let id3 = by_name(&n, "eth3");
    assert_eq!(n.started[&id3].0.addr.to_string(), "10.9.1.1");
    router(&mut n, 5, "fe80::2", true);
    router(&mut n, 6, "fe80::2", true);
    assert_eq!(n.started.len(), 4);
    let sock = |a: &str, i| SocketAddr::V6(SocketAddrV6::new(a.parse().unwrap(), 179, 0, i));
    for (k, name, i) in [(21, "eth1", 5), (22, "eth2", 6)] {
        let id = by_name(&n, name);
        assert_eq!(scope::to_socket(n.started[&id].0.addr, 179), sock("fe80::2", i));
        n.up_on(k, id, sock("fe80::1", i), sock("fe80::2", i), |o| o.asn = 65000 + k as u32);
    }
    n.run();
    // IPv4 with an IPv6 next hop, valid on this link only.
    n.send(21, P, "nh=fe80::2");
    n.send(22, "10.2.0.0/16", "nh=fe80::2");
    assert_eq!(m.get(0, P), "fe80::2%5 [20/0]");
    assert_eq!(m.get(0, "10.2.0.0/16"), "fe80::2%6 [20/0]");
    // Ours towards others; never one of another link.
    assert!(n.adv(11, P).starts_with("nh=10.0.0.1 "), "{}", n.adv(11, P));
    assert!(n.adv(22, P).starts_with("nh=fe80::1 path=65000,65021"), "{}", n.adv(22, P));
    n.send(21, "2001:db8::/32", "nh=2001:db8:1::2");
    assert!(n.cmd("show bgp summary").contains("eth1 "));
    assert!(n.cmd("show bgp neighbors eth1").contains("BGP neighbor on eth1: "));
    assert!(n.cmd(&format!("show bgp {P}")).contains("fe80::2 from eth1"));
    // The link goes down, then the router disappears.
    link(&mut n, 5, "eth1", &["fe80::1/64"], false);
    assert_eq!(m.get(0, P), "-");
    router(&mut n, 6, "fe80::2", false);
    assert_eq!(m.get(0, "10.2.0.0/16"), "-");
    assert_eq!(n.sims[&22].closed.as_ref().unwrap().code, 6);
    assert!(!n.started.contains_key(&by_name(&n, "eth2")));
    // Another address: another session.
    link(&mut n, 7, "eth3", &["10.9.1.5/30"], true);
    assert_eq!(n.started[&id3].0.addr.to_string(), "10.9.1.6");
    n.conf("router bgp 65000\n no neighbor eth1\n no neighbor eth2\n no neighbor eth3");
    assert!(m.advertise.lock().unwrap().is_empty());
    n.finish();
}

#[test]
fn link_local_neighbour_by_address() {
    let (mut n, m) = start(&[], "
 no bgp ipv6-auto-ra
 neighbor fe80::9 remote-as 65019
 neighbor fe80::9 interface eth4
 neighbor eth5 interface remote-as internal
");
    assert!(n.started.is_empty());
    link(&mut n, 8, "eth4", &["fe80::1/64"], true);
    link(&mut n, 9, "eth5", &["fe80::1/64"], true);
    assert_eq!(n.started.len(), 1);
    let c = n.started.values().next().unwrap().0.clone();
    assert_eq!((scope::of(c.addr), scope::bare(c.addr).to_string()), (8, "fe80::9".into()));
    assert!(m.advertise.lock().unwrap().is_empty());
    n.finish();
}

#[test]
fn routes_of_an_earlier_process_go_when_all_is_there() {
    let swept = |n: &mut Net, m: &Mock| {
        for _ in 0..3 {
            n.e.tick();
            n.run();
        }
        m.swept.lock().unwrap().clone()
    };
    for restart in ["", " bgp graceful-restart\n"] {
        let (mut n, m) = start(&[11, 12], restart);
        n.send(11, P, "path=65011");
        nh(&mut n, 0, 11, true, true, 0);
        n.eor(11, V4Unicast);
        assert_eq!(swept(&mut n, &m), [0; 0], "one neighbour is not done");
        n.eor(12, V4Unicast);
        assert_eq!(swept(&mut n, &m), [1], "after the route");
        assert_eq!(swept(&mut n, &m), [1], "once");
        n.finish();
    }
    let (mut n, m) = start(&[11, 12], " bgp graceful-restart rib-stale-time 60\n");
    assert_eq!(swept(&mut n, &m), [0; 0]);
    n.e.left.since -= Duration::from_secs(60);
    assert_eq!(swept(&mut n, &m), [0], "time is up");
    n.finish();
}

#[test]
fn the_rib_waits_as_long_as_the_neighbours() {
    let (mut n, m) = start(&[11], "");
    assert_eq!(*m.limits.lock().unwrap(), [120]);
    n.conf("router bgp 65000\n bgp graceful-restart restart-time 300\n");
    n.conf("router bgp 65000 vrf RED\n");
    assert_eq!(*m.limits.lock().unwrap(), [120, 300], "the longest, and only changes");
    n.conf("router bgp 65000\n no bgp graceful-restart restart-time\n");
    assert_eq!(*m.limits.lock().unwrap(), [120, 300, 120]);
    n.finish();
}

/// `set table` in a route map.
#[test]
fn routes_over_a_policy() {
    let conf = " address-family ipv4 unicast\n  neighbor 10.0.0.11 route-map C in\n";
    let (mut n, m) = start(&[11], conf);
    n.conf("route-map C permit 10\n set sr-te color 7\nexit\n");
    n.send(11, P, "path=65011");
    // The address alone is reachable, with the color it is not known yet.
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(m.get(0, P), "-");
    let colored = |n: &mut Net, reachable| {
        n.e.handle(Event::Rib(RibEvent::NextHop(NextHopStatus { vrf: VrfId::DEFAULT, addr: ip(11), reachable, connected: true, metric: 0, ifindexes: vec![], color: 7, labels: Default::default(), nexthops: vec![], distance: 0, prefix: None, gateways: vec![], learned: None })));
        n.run();
    };
    colored(&mut n, true);
    assert_eq!(m.get(0, P), "10.0.0.11 color 7 [20/0]");
    // The other way around: only the policy leads there.
    nh(&mut n, 0, 11, false, false, 0);
    assert_eq!(m.get(0, P), "10.0.0.11 color 7 [20/0]");
    assert!(n.cmd("show bgp nexthop").contains("10.0.0.11 SR-TE color 7 - valid"));
    colored(&mut n, false);
    assert_eq!(m.get(0, P), "-");
    n.finish();
}

#[test]
fn routes_in_another_table() {
    let map = |t: &str| format!("route-map T permit 5\n match tag 7\nexit\nroute-map T permit 10\n{t}exit\n");
    let conf = " address-family ipv4 unicast\n  neighbor 10.0.0.11 route-map T in\n  neighbor 10.0.0.11 soft-reconfiguration inbound\n";
    let (mut n, m) = start(&[11, 12], conf);
    n.conf(&map(" set table 77\n"));
    n.send(11, P, "path=65011");
    nh(&mut n, 0, 11, true, true, 0);
    let t = VrfId::table(77).0;
    assert_eq!((m.get(t, P), m.get(0, P)), ("10.0.0.11@0 [20/0]".into(), "-".into()));
    n.conf(&map(" no set table 77\n"));
    assert_eq!((m.get(t, P), m.get(0, P)), ("-".into(), "10.0.0.11 [20/0]".into()));
    n.conf(&map(" set table 78\n"));
    assert_eq!((m.get(VrfId::table(78).0, P), m.get(0, P)), ("10.0.0.11@0 [20/0]".into(), "-".into()));
    n.finish();
}

fn end_of_patience(n: &mut Net) {
    n.e.rejoined();
    n.run();
}

#[test]
fn sessions_survive_a_new_rib() {
    let (mut n, m) = start(&[11, 12], " address-family ipv4 unicast\n redistribute static\n exit-address-family\n");
    redist(&mut n, 0, "10.8.0.0/16", Proto::Static, Some(5));
    redist(&mut n, 0, "10.9.0.0/16", Proto::Static, Some(5));
    n.send(11, P, "path=65011");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(m.get(0, P), "10.0.0.11 [20/0]");
    let before = n.sims[&12].adj.clone();
    assert_eq!(before.len(), 3);
    n.sims.get_mut(&12).unwrap().log.clear();
    let m = n.replace_rib().unwrap();
    assert_eq!(m.get(0, P), "10.0.0.11 [20/0]");
    // It does not know the next hop yet; OSPF has to start again as well.
    nh(&mut n, 0, 11, false, false, 0);
    redist(&mut n, 0, "10.8.0.0/16", Proto::Static, Some(5));
    n.run();
    assert_eq!(m.get(0, P), "10.0.0.11 [20/0]");
    assert_eq!(n.sims[&12].log, [""; 0], "neighbours notice nothing");
    // New routes are handled as always.
    n.send(11, "10.2.0.0/16", "path=65011");
    assert_eq!(m.get(0, "10.2.0.0/16"), "10.0.0.11 [20/0]");
    nh(&mut n, 0, 11, true, true, 0);
    end_of_patience(&mut n);
    assert_eq!(m.get(0, P), "10.0.0.11 [20/0]");
    // This one is not there any more.
    assert_eq!(n.adv(12, "10.9.0.0/16"), "-");
    assert_ne!(n.adv(12, "10.8.0.0/16"), "-");
    // From now on everything counts at once.
    nh(&mut n, 0, 11, false, false, 0);
    assert_eq!(m.get(0, P), "-");
    n.finish();
}

#[test]
fn next_hops_that_stay_away_after_a_restart() {
    let (mut n, _) = start(&[11, 12], "");
    n.send(11, P, "path=65011");
    nh(&mut n, 0, 11, true, true, 0);
    let m = n.replace_rib().unwrap();
    nh(&mut n, 0, 11, false, false, 0);
    assert_ne!(n.adv(12, P), "-");
    end_of_patience(&mut n);
    assert_eq!((m.get(0, P), n.adv(12, P)), ("-".into(), "-".into()));
    n.finish();
}

#[test]
fn a_vrf_that_vanished_with_the_rib() {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m.clone()), "router bgp 65000 vrf RED\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n neighbor 10.0.0.11 remote-as 65011\n");
    n.e.handle(Event::Rib(RibEvent::Vrf(VrfInfo { id: VrfId(7), name: "RED".into(), table: 7, router_id: None })));
    n.run();
    n.up(11);
    n.send(11, P, "path=65011");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!(m.get(7, P), "10.0.0.11 [20/0]");
    let m = n.replace_rib().unwrap();
    assert_eq!(m.get(7, P), "10.0.0.11 [20/0]");
    assert!(n.sims[&11].closed.is_none());
    end_of_patience(&mut n);
    // The RIB has removed its routes with it.
    assert!(n.e.vrfs.is_empty() && n.sims[&11].closed.is_some());
}

/// Some neighbours close the connection as soon as they have read that we go. That is not to
/// withdraw what stays in the kernel for the next process.
#[test]
fn routes_stay_at_the_end() {
    for back in [false, true] {
        let (mut n, m) = start(&[11], "");
        n.send(11, P, "path=65011");
        nh(&mut n, 0, 11, true, true, 0);
        assert_ne!(m.get(0, P), "-");
        let (tx, rx) = crossbeam_channel::unbounded();
        n.e.rx = rx;
        let (peer, epoch) = (n.sims[&11].id, n.sims[&11].epoch);
        tx.send(Event::Stop { back }).unwrap();
        tx.send(Event::Down { peer, epoch, why: Down::Lost("connection closed by peer") }).unwrap();
        n.e.run();
        assert_ne!(m.get(0, P), "-", "back: {back}");
    }
}

/// Route maps of `redistribute` see the tag, the next hop and the interface of the route.
#[test]
fn redistribution_by_what_the_route_is() {
    let (mut n, _m) = start(&[11], "
 address-family ipv4 unicast
  redistribute static route-map S
ip prefix-list HOP seq 5 permit 10.0.0.200/32
route-map S permit 10
 match tag 77
 set community 1:77
route-map S permit 20
 match interface eth7
 set community 1:7
route-map S permit 30
 match ip next-hop type blackhole
 set community 1:6
route-map S permit 40
 match ip next-hop prefix-list HOP
 set community 1:5
");
    n.e.handle(Event::Rib(RibEvent::Interface(link_info(0, 7, "eth7", &[], true))));
    let mut add = |p: &str, hop: NextHop, tag: u32| {
        let route = RouteAttrs { tag, ..RouteAttrs::new(NextHopGroup::new(vec![hop], false), 1) };
        n.e.handle(Event::Rib(RibEvent::Redistribute { vrf: VrfId(0), routes: vec![RedistributedRoute { prefix: p.parse().unwrap(), proto: Proto::Static, route: Some(route) }] }));
        n.run();
        n.adv(11, p).split(' ').find(|w| w.starts_with("comm=")).unwrap_or("-").to_string()
    };
    assert_eq!(add("10.1.0.0/16", NextHop::gateway(ip(200)), 77), "comm=1:77");
    assert_eq!(add("10.2.0.0/16", NextHop { ifindex: 7, ..NextHop::gateway(ip(201)) }, 0), "comm=1:7");
    assert_eq!(add("10.3.0.0/16", NextHop::blackhole(), 0), "comm=1:6");
    assert_eq!(add("10.4.0.0/16", NextHop::gateway(ip(200)), 0), "comm=1:5");
    assert_eq!(add("10.5.0.0/16", NextHop::gateway(ip(201)), 0), "-", "none of all this");
    // It is still announced with our own address.
    assert!(n.adv(11, "10.4.0.0/16").starts_with("nh=10.0.0.1 "));
    assert!(n.cmd("show bgp ipv4 unicast 10.1.0.0/16").contains(", tag 77,"));
    n.finish();
}
