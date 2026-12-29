//! BGP as the main program uses it.

use frr_bgp::module::BgpModule;
use module_api::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

fn start() -> Arc<dyn Instance> {
    BgpModule.start(Context::for_test("bgp")).unwrap()
}

fn configure(i: &Arc<dyn Instance>, text: &str) -> Vec<Result<(), CmdError>> {
    i.configure(&module_api::config::parse(text))
}

#[test]
fn statements_are_judged_one_by_one() {
    let i = start();
    // No BGP instance yet, so nothing needs the RIB.
    let r = configure(
        &i,
        "ip prefix-list P permit 10.0.0.0/8 le 24
route-map M permit 10
 match ip address prefix-list P
 match metric-type type-1
 set local-preference 200
 set community 1:x
exit
bgp as-path access-list A permit ^1_
interface eth0
exit
router ospf
exit
bgp nonsense
no bgp as-path access-list B",
    );
    let bad: Vec<_> = r.iter().enumerate().filter(|(_, r)| r.is_err()).map(|(n, r)| (n, r.clone().unwrap_err() == CmdError::Unknown)).collect();
    assert_eq!(bad, [(3, true), (5, false), (7, true), (8, true), (9, true), (10, false)], "{r:?}");
    assert_eq!(i.running_config(), "route-map M permit 10\n match ip address prefix-list P\n set local-preference 200\nexit\n!\nbgp as-path access-list A permit ^1_\n");
    // Again: nothing changes, and it is no error.
    assert!(configure(&i, "route-map M permit 10\n set local-preference 200").iter().all(Result::is_ok));
    assert!(configure(&i, "no route-map M permit 10\nno ip prefix-list P").iter().all(Result::is_ok));
    assert_eq!(i.running_config(), "bgp as-path access-list A permit ^1_\n");
    i.stop(Stop::Shutdown);
}

/// FRR writes that a neighbour is in a group before its AS. What is refused elsewhere in the
/// file, or is for others, must not come between the two.
#[test]
fn members_come_before_their_as() {
    for members in 1..=9 {
        let i = start();
        let each: String = (1..=members)
            .map(|n| format!(" neighbor 192.0.2.{n} peer-group TRANSIT\n neighbor 192.0.2.{n} remote-as {}\n neighbor eth{n} interface peer-group TRANSIT\n neighbor eth{n} remote-as external\n", 65010 + n))
            .collect();
        let bgp = format!("router bgp 65000\n neighbor TRANSIT peer-group\n{each}exit\n");
        let r = configure(&i, &format!("frr defaults datacenter\n{bgp}route-map SRC permit 10\n set src 192.0.2.9\n match metric-type type-1\nexit\nno ip prefix-list NONE\n"));
        // There is no RIB in this test.
        let wrong: Vec<_> = r.iter().filter(|r| matches!(r, Err(CmdError::Failed(e)) if !e.contains("RIB"))).collect();
        assert!(wrong.is_empty(), "{members}: {wrong:?}");
        assert!(i.running_config().contains(&bgp), "{members}: {}", i.running_config());
        i.stop(Stop::Shutdown);
    }
}

/// Neighbours that are added later on stand after the address families that name them. What is
/// for others must not separate them, and `no` stays the last word.
#[test]
fn address_families_come_before_their_neighbours() {
    for n in 1..=9 {
        let i = start();
        let family: String = (1..=n).map(|n| format!("  neighbor 192.0.2.{n} activate\n  neighbor 192.0.2.{n} route-map OUT out\n")).collect();
        let each: String = (1..=n).map(|n| format!(" neighbor 192.0.2.{n} remote-as {}\n neighbor 192.0.2.{n} description {n}\n", 65010 + n)).collect();
        let bgp = format!("router bgp 65000\n address-family ipv6 unicast\n{family} exit-address-family\n{each}");
        let r = configure(&i, &format!("{bgp}exit\nroute-map SRC permit 10\n set src 192.0.2.9\nexit\n"));
        let wrong: Vec<_> = r.iter().filter(|r| matches!(r, Err(CmdError::Failed(e)) if !e.contains("RIB"))).collect();
        assert!(wrong.is_empty(), "{n}: {wrong:?}");
        assert!(i.running_config().starts_with(&bgp), "{n}: {}", i.running_config());
        // One that is gone in the end does not come back, nor is it an error that another is
        // not there.
        let r = configure(&i, "router bgp 65000\n address-family ipv4 unicast\n  neighbor 198.51.100.7 route-map OUT out\n  neighbor 198.51.100.8 route-map OUT out\n exit-address-family\n neighbor 198.51.100.7 remote-as 65077\n no neighbor 198.51.100.7\nexit\nroute-map SRC permit 10\n set src 192.0.2.10\n");
        assert!(matches!(&r[3], Err(CmdError::Failed(e)) if e.contains("remote-as is missing")), "{r:?}");
        assert!(!i.running_config().contains("198.51.100"), "{}", i.running_config());
        i.stop(Stop::Shutdown);
    }
}

#[test]
fn without_a_rib_the_reason_is_given() {
    let i = start();
    let r = configure(&i, "router bgp 65001\n bgp router-id 1.1.1.1");
    assert!(matches!(&r[0], Err(CmdError::Failed(e)) if e.contains("RIB")), "{r:?}");
    assert!(i.command("show bgp summary", &mut vec![]).is_err());
}

#[test]
fn rpki_belongs_to_bgp_also_in_a_vrf() {
    let i = start();
    let r = configure(&i, "vrf red\n rpki\n  rpki cache tcp 192.0.2.1 323 preference 1\n exit\n vni 5\nexit\nrpki\n rpki expire_interval 5\n rpki retry_interval 5");
    let bad: Vec<_> = r.iter().enumerate().filter(|(_, r)| r.is_err()).map(|x| x.0).collect();
    // The `vrf` line itself and the VNI belong to others.
    assert_eq!(bad, [0, 3, 5], "{r:?}");
    assert!(i.running_config().starts_with("vrf red\n rpki\n  rpki cache tcp 192.0.2.1 323 preference 1\n"), "{}", i.running_config());
    i.stop(Stop::Shutdown);
}

#[test]
fn snmp_objects_come_and_go_with_the_rib() {
    let i = start();
    let m = i.mib().expect("objects for SNMP");
    assert_eq!(m.roots().len(), 3);
    // BGP does not run.
    assert_eq!(m.next(&m.roots()[0]), None);
    let r = configure(&i, "no bgp snmp traps rfc4382\nbgp snmp traps bgp4-mibv2\nbgp snmp traps rfc4273\nbgp snmp traps x");
    assert!(r[..3].iter().all(Result::is_ok) && r[3].is_err(), "{r:?}");
    assert!(i.running_config().starts_with("no bgp snmp traps rfc4382\nbgp snmp traps bgp4-mibv2\n"), "{}", i.running_config());
}

/// A RIB that knows only who has connected, and how often routes have changed.
#[derive(Default)]
struct Rib(Arc<AtomicU32>, Arc<AtomicU32>);
struct Client(Mutex<rib_api::EventSink>, Arc<AtomicU32>);

impl rib_api::RibService for Rib {
    fn connect(&self, _: rib_api::Proto, sink: rib_api::EventSink) -> Result<Box<dyn rib_api::RibClient>, rib_api::RibClosed> {
        self.0.fetch_add(1, SeqCst);
        Ok(Box::new(Client(sink.into(), self.1.clone())))
    }
}

impl rib_api::RibClient for Client {
    fn submit(&self, _: rib_api::RouteBatch) -> Result<(), rib_api::RibClosed> {
        self.1.fetch_add(1, SeqCst);
        Ok(())
    }
    fn sync(&self, n: u64) -> Result<(), rib_api::RibClosed> {
        self.0.lock().unwrap()(rib_api::RibEvent::Synced(n));
        Ok(())
    }
    fn subscribe(&self, _: rib_api::Subscription) -> Result<(), rib_api::RibClosed> {
        Ok(())
    }
    fn track_nexthop(&self, _: rib_api::VrfId, _: std::net::IpAddr) -> Result<(), rib_api::RibClosed> {
        Ok(())
    }
    fn untrack_nexthop(&self, _: rib_api::VrfId, _: std::net::IpAddr) -> Result<(), rib_api::RibClosed> {
        Ok(())
    }
    fn flush(&self, _: Option<rib_api::VrfId>) -> Result<(), rib_api::RibClosed> {
        self.1.fetch_add(1, SeqCst);
        Ok(())
    }
}

fn until(what: &dyn Fn() -> bool) -> bool {
    (0..500).any(|_| what() || { std::thread::sleep(std::time::Duration::from_millis(10)); false })
}

#[test]
fn bgp_waits_for_the_rib_and_connects_again() {
    let ctx = Context::for_test("bgp");
    let i = BgpModule.start(ctx.clone()).unwrap();
    assert!(configure(&i, "router bgp 65001\n bgp router-id 1.1.1.1\n neighbor 192.0.2.1 remote-as 65002")[0].is_err());
    let shown = || i.command("show bgp summary", &mut vec![]).is_ok();
    let connected = |r: &Rib, n: u32| r.0.load(SeqCst) == n;
    let (one, two) = (Rib::default(), Rib::default());
    let provide = |r: &Rib| ctx.services().provide::<dyn RibService>(Arc::new(Rib(r.0.clone(), r.1.clone())));
    let p = provide(&one);
    assert!(until(&shown));
    drop(p);
    // BGP goes on alone, and then with the new one.
    assert!(shown());
    let _p = provide(&two);
    assert!(until(&|| connected(&two, 1)));
    assert!(shown() && connected(&one, 1));
    i.stop(Stop::Shutdown);
    assert!(!shown());
}

/// Another instance goes on, whether BGP runs or not.
#[test]
fn an_instance_follows_another() {
    let services = Services::default();
    let rib = Rib::default();
    let _p = services.provide::<dyn RibService>(Arc::new(Rib(rib.0.clone(), rib.1.clone())));
    let start = |takes_over, text: &str| {
        let setup = Setup { module: "bgp", generation: 0, restarted: false, takes_over, state_dir: std::env::temp_dir(), services: services.clone(), on_failure: Box::new(|f| panic!("{f:?}")) };
        let i = BgpModule.start(Context::new(setup)).unwrap();
        assert!(configure(&i, text).iter().all(Result::is_ok));
        i.loaded(true);
        i
    };
    let shown = |i: &Arc<dyn Instance>, c: &str| {
        let mut o = vec![];
        i.command(c, &mut o).map(|_| String::from_utf8(o).unwrap())
    };
    let follow = |old: Arc<dyn Instance>, works: bool| {
        let new = start(true, &old.running_config());
        let (mut out, input) = handover::pair(BgpModule.handover_format()).unwrap();
        std::thread::scope(|s| {
            let new = &new;
            let t = s.spawn(move || {
                let mut i = input().unwrap();
                new.adopt(&mut i).unwrap();
                i.finish().unwrap();
            });
            old.export(&mut out).unwrap();
            out.finish().unwrap();
            t.join().unwrap();
        });
        let (goes, ends) = if works { (new, old) } else { (old, new) };
        if works {
            ends.release();
            goes.go();
        } else {
            goes.resume();
            ends.stop(Stop::Restart);
        }
        goes
    };
    let mut i = start(false, "route-map M permit 10");
    for works in [true, false, true] {
        i = follow(i, works);
        assert!(shown(&i, "show bgp summary").is_err());
    }
    // None of them has needed the RIB.
    assert_eq!(rib.0.load(SeqCst), 0);
    assert!(configure(&i, "router bgp 65001\n bgp router-id 1.1.1.1\n no bgp network import-check\n address-family ipv4 unicast\n  network 10.1.0.0/16\n  aggregate-address 10.0.0.0/8").iter().all(Result::is_ok));
    let table = |i: &Arc<dyn Instance>| shown(i, "show bgp ipv4 unicast").unwrap();
    assert!(until(&|| table(&i).contains("Displayed 2 routes") && rib.1.load(SeqCst) > 0), "{}", table(&i));
    let (changes, before) = (rib.1.load(SeqCst), table(&i));
    for works in [true, false, true, true] {
        i = follow(i, works);
        assert_eq!((rib.1.load(SeqCst), table(&i)), (changes, before.clone()));
    }
    // It can be configured, and stopped.
    assert!(configure(&i, "router bgp 65001\n address-family ipv4 unicast\n  network 10.2.0.0/16").iter().all(Result::is_ok));
    assert!(until(&|| table(&i).contains("Displayed 3 routes")));
    assert!(configure(&i, "router bgp 65001\n address-family ipv4 unicast\n  no aggregate-address 10.0.0.0/8").iter().all(Result::is_ok));
    assert!(until(&|| table(&i).contains("Displayed 2 routes") && rib.1.load(SeqCst) > changes));
    assert!(configure(&i, "no router bgp 65001").iter().all(Result::is_ok));
    assert!(shown(&i, "show bgp summary").is_err());
    i.stop(Stop::Shutdown);
}
