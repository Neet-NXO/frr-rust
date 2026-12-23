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
