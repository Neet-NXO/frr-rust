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
