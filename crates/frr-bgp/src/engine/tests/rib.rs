//! The interface to the routing information base.

use super::*;
use rib_api::{InterfaceAddr, InterfaceInfo, NextHopStatus, Proto, RedistributedRoute, RibClosed, Subscription, VrfInfo};

#[derive(Default)]
struct Mock {
    fib: Mutex<BTreeMap<(u32, String), String>>,
    tracked: Mutex<Vec<(u32, IpAddr)>>,
    sub: Mutex<Option<Subscription>>,
}

impl RibClient for Mock {
    fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
        let mut f = self.fib.lock().unwrap();
        for o in b.ops() {
            let k = (b.vrf.0, o.prefix.to_string());
            match o.attrs {
                Some(a) => {
                    let a = &b.all_attrs()[a.index()];
                    let h: Vec<String> = a.group.nexthops().iter().map(|n| match n.gateway {
                        Some(g) => format!("{g}{}", if n.weight > 1 { format!("*{}", n.weight) } else { String::new() }),
                        None => "blackhole".into(),
                    }).collect();
                    f.insert(k, format!("{} [{}/{}]{}", h.join(","), a.distance, a.metric, if a.group.recursive { " recursive" } else { "" }));
                }
                None => assert!(f.remove(&k).is_some(), "withdrawing a route that is not installed: {k:?}"),
            }
        }
        Ok(())
    }
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed> {
        *self.sub.lock().unwrap() = Some(s);
        Ok(())
    }
    fn track_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed> {
        self.tracked.lock().unwrap().push((vrf.0, addr));
        Ok(())
    }
    fn untrack_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed> {
        let mut t = self.tracked.lock().unwrap();
        let i = t.iter().position(|x| *x == (vrf.0, addr)).expect("was tracked");
        t.remove(i);
        Ok(())
    }
    fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
        self.fib.lock().unwrap().clear();
        Ok(())
    }
}

impl Mock {
    fn get(&self, vrf: u32, p: &str) -> String {
        // The submitting thread runs behind the engine.
        std::thread::sleep(Duration::from_millis(30));
        self.fib.lock().unwrap().get(&(vrf, p.into())).cloned().unwrap_or("-".into())
    }
}

fn nh(n: &mut Net, vrf: u32, a: u8, reachable: bool, connected: bool, metric: u32) {
    n.e.handle(Event::Rib(RibEvent::NextHop(NextHopStatus { vrf: VrfId(vrf), addr: ip(a), reachable, connected, metric, ifindexes: vec![], color: 0, labels: Default::default(), nexthops: vec![], distance: 110, prefix: None })));
    n.run();
}

fn start(peers: &[u8], more: &str) -> (Net, Arc<Mock>) {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m.clone()), &conf(peers, more));
    for p in peers {
        n.up(*p);
    }
    n.run();
    (n, m)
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
    assert!(m.tracked.lock().unwrap().is_empty());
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
    // Link bandwidth (1:2) gives weights.
    n.send(2, P, "path=9 ecomm=4004000049742400");
    n.send(4, P, "path=9 ecomm=4004000049f42400");
    let r = m.get(0, P);
    assert!(r.contains("10.0.0.2*50") && r.contains("10.0.0.4*100"), "{r}");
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
}

fn iface(n: &mut Net, up: bool) {
    let i = InterfaceInfo {
        ifindex: 3,
        name: "eth0".into(),
        vrf: VrfId(0),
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
        addrs: vec![
            InterfaceAddr { addr: ip(1), len: 24, peer: None },
            InterfaceAddr { addr: "fd00::1".parse().unwrap(), len: 64, peer: None },
            InterfaceAddr { addr: "fe80::1".parse().unwrap(), len: 64, peer: None },
        ],
    };
    n.e.handle(Event::Rib(RibEvent::Interface(i)));
    n.run();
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
    // Interface down: external sessions end at once, internal ones stay.
    iface(&mut n, false);
    assert!(n.sims[&12].closed.is_none());
    assert!(n.e.peer(n.sims[&11].id).sess.is_none() && n.e.peer(n.sims[&12].id).sess.is_none());
    assert!(n.e.peer(n.sims[&2].id).sess.is_some());
    assert_eq!(m.get(0, P), "-");
    n.finish();
}

#[test]
fn vrf_instances_follow_the_kernel() {
    let m = Arc::new(Mock::default());
    let mut n = Net::new(Some(m.clone()), "router bgp 65000 vrf RED\n bgp router-id 10.0.0.1\n no bgp ebgp-requires-policy\n neighbor 10.0.0.11 remote-as 65011\n");
    assert!(n.started.is_empty(), "waits for the VRF to exist");
    let vrf = |id| RibEvent::Vrf(VrfInfo { id: VrfId(id), name: "RED".into(), table: 100, router_id: None });
    n.e.handle(Event::Rib(vrf(7)));
    n.up(11);
    n.send(11, P, "");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!(m.get(7, P), "10.0.0.11 [20/0]");
    n.e.handle(Event::Rib(RibEvent::VrfGone { id: VrfId(7), name: "RED".into() }));
    n.run();
    assert!(n.started.is_empty());
    assert_eq!(n.sims[&11].closed.as_ref().unwrap().code, 6);
    n.finish();
}
