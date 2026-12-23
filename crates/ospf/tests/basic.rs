mod common;
use common::Net;
use ospf::engine::NbrState::*;

const V2: &str = "interface lo\n ip ospf area 0\nrouter ospf\n network 10.0.0.0/8 area 0\n";

#[test]
fn two_routers_on_a_lan() {
    let mut n = Net::new(false);
    for _ in 0..2 {
        n.router(V2);
    }
    n.iface(0, "lo", &["1.1.1.1/32"]);
    n.iface(1, "lo", &["2.2.2.2/32"]);
    n.link(&[(0, "eth0", "10.0.0.1/24"), (1, "eth0", "10.0.0.2/24")]);
    n.run(60_000);
    assert_eq!(n.state(0), [(0x02020202, Full)]);
    n.check_sync();
    assert!(n.deliver_to(0, "2.2.2.2").contains(&1));
    assert!(n.deliver_to(1, "1.1.1.1").contains(&0));
}
