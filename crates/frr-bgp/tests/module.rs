//! BGP as the main program uses it.

use frr_bgp::module::BgpModule;
use module_api::*;
use std::sync::Arc;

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

/// A RIB that knows only who has connected.
#[derive(Default)]
struct Rib(Arc<std::sync::atomic::AtomicU32>);
struct Client;

impl rib_api::RibService for Rib {
    fn connect(&self, _: rib_api::Proto, _: rib_api::EventSink) -> Result<Box<dyn rib_api::RibClient>, rib_api::RibClosed> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Box::new(Client))
    }
}

impl rib_api::RibClient for Client {
    fn submit(&self, _: rib_api::RouteBatch) -> Result<(), rib_api::RibClosed> {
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
        Ok(())
    }
}

#[test]
fn bgp_waits_for_the_rib_and_connects_again() {
    let ctx = Context::for_test("bgp");
    let i = BgpModule.start(ctx.clone()).unwrap();
    assert!(configure(&i, "router bgp 65001\n bgp router-id 1.1.1.1\n neighbor 192.0.2.1 remote-as 65002")[0].is_err());
    let shown = || i.command("show bgp summary", &mut vec![]).is_ok();
    let until = |what: &dyn Fn() -> bool| (0..500).any(|_| what() || { std::thread::sleep(std::time::Duration::from_millis(10)); false });
    let connected = |r: &Rib, n: u32| r.0.load(std::sync::atomic::Ordering::SeqCst) == n;
    let (one, two) = (Rib::default(), Rib::default());
    let provide = |r: &Rib| ctx.services().provide::<dyn RibService>(Arc::new(Rib(r.0.clone())));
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
