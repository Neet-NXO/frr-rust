//! Babel over real sockets, between ourselves and with the original FRR.

use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&babel::MODULE];
const FAST: &str = " babel wired\n babel hello-interval 500\n babel update-interval 2000\nexit\n";

/// a - b - c, with networks behind a and c.
fn row() -> [Ns; 3] {
    let n = ["a", "b", "c"].map(Ns::new);
    link((&n[0], "eth0", "10.0.1.1/24"), (&n[1], "eth0", "10.0.1.2/24"));
    link((&n[1], "eth1", "10.0.2.2/24"), (&n[2], "eth0", "10.0.2.3/24"));
    behind(&n[0], 1);
    behind(&n[2], 3);
    n[1].sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1");
    n
}

fn behind(n: &Ns, net: u8) {
    n.ip("link add stub type veth peer name far");
    n.sh(&format!("ip link set far up; ip addr add 10.9.{net}.1/24 dev stub; ip addr add 2001:db8:{net}::1/64 dev stub nodad; ip link set stub up"));
}

fn conf(extra: &str) -> String {
    format!("interface eth0\n{FAST}interface eth1\n{FAST}router babel\n network eth0\n network eth1\n redistribute ipv4 connected\n redistribute ipv6 connected\n{extra}exit\n")
}

fn has(ns: &Ns, route: &str) -> bool {
    let v = if route.contains(':') { "-6" } else { "-4" };
    // The next hop of an unreachable one is in another line.
    ns.ip(&format!("{v} route show {route}")).lines().any(|l| l.starts_with(route) && !l.contains(" proto kernel "))
}
fn has_net(ns: &Ns, net: u8) -> bool {
    has(ns, &format!("10.9.{net}.0/24")) && has(ns, &format!("2001:db8:{net}::/64"))
}
fn ping(a: &Ns) {
    a.sh("ping -c1 -W3 -I 10.9.1.1 10.9.3.1");
    a.sh("ping -c1 -W3 -I 2001:db8:1::1 2001:db8:3::1");
}

#[test]
fn between_ourselves() {
    if !available() || !has_ipv6() {
        return;
    }
    let [a, b, c] = row();
    let ha = Host::start(&a, MODULES, &conf(""));
    let hb = Host::start(&b, MODULES, &conf(""));
    let hc = Host::start(&c, MODULES, &conf(""));
    eventually("routes", 10, || has_net(&a, 3) && has_net(&c, 1));
    ping(&a);
    // A route of its own is not replaced.
    assert!(b.ip("route show 10.0.1.0/24").contains("proto kernel"));
    let t = ha.show("show babel route");
    assert!(t.lines().any(|l| l.starts_with("10.9.3.0/24 metric 192 refmetric 96 id ") && l.contains(" via eth0 neigh fe80::") && l.ends_with(" nexthop 10.0.1.2 (installed)")), "{t}");
    assert!(t.contains("10.9.1.0/24 metric 0 (exported)\n") && t.contains("2001:db8:1::/64 metric 0 (exported)\n"), "{t}");
    assert_eq!(ha.show("show babel route 10.9.3.77").lines().count(), 1);
    assert_eq!(ha.show("show babel route 2001:db8:3::/64").lines().count(), 1);
    let t = hb.show("show babel neighbor");
    assert!(t.lines().count() == 2 && t.lines().all(|l| l.starts_with("Neighbour fe80::") && l.ends_with(" rxcost 96 txcost 96 rtt 0.000 rttcost 0.")), "{t}");
    let t = hb.show("show babel interface eth1");
    assert!(t.starts_with("eth1 is up\n  ifindex ") && t.contains("  Babel protocol is running on this interface\n  Operating mode is \"wired\"\n  Split horizon mode is On\n  Hello interval is 500 ms\n"), "{t}");
    assert!(hb.show("show babel interface lo").contains("not enabled on this interface"));
    assert!(hb.show("show babel parameters").contains("  port                  = 6696\n"));

    // Changes are known at once.
    c.ip("link set stub down");
    eventually("no network", 3, || !has(&a, "10.9.3.0/24"));
    c.sh("ip link set stub up; ip addr replace 2001:db8:3::1/64 dev stub nodad");
    eventually("the networks again", 8, || has_net(&a, 3));
    hb.conf("ipv6 prefix-list L seq 5 deny 2001:db8:3::/64\nipv6 prefix-list L seq 10 permit any\nrouter babel\n ipv6 distribute-list prefix L out eth0");
    eventually("only IPv4", 4, || !has(&a, "2001:db8:3::/64") && has(&a, "10.9.3.0/24"));
    hb.conf("router babel\n no ipv6 distribute-list prefix L out eth0");
    eventually("the networks again", 6, || has_net(&a, 3));
    c.sh("ip route add 172.20.0.0/16 via 10.9.3.77");
    hc.conf("router babel\n redistribute ipv4 kernel");
    eventually("another route", 3, || has(&a, "172.20.0.0/16"));
    c.sh("ip route del 172.20.0.0/16");
    eventually("no other route", 3, || !has(&a, "172.20.0.0/16"));
    ha.conf("interface eth0\n babel enable-timestamps");
    hb.conf("interface eth0\n babel enable-timestamps");
    eventually("round trip times", 6, || ha.show("show babel neighbor").lines().any(|l| !l.contains(" rtt 0.000 ")));

    // Stopping says goodbye, starting takes up the old state.
    drop(hc);
    eventually("goodbye", 3, || !has_net(&a, 3) && !has(&a, "10.9.3.0/24"));
    let _hc = Host::start(&c, MODULES, &conf(""));
    eventually("the networks again", 10, || has_net(&a, 3));
    ha.conf("no router babel");
    eventually("no routes", 3, || !has(&a, "10.9.3.0/24") && !has(&a, "2001:db8:3::/64"));
    assert_eq!(ha.show("show babel neighbor"), "Babel is not running\n");
    ha.conf(&conf(""));
    eventually("routes again", 10, || has_net(&a, 3) && has_net(&c, 1));
}

fn frr(ns: &Ns, conf: &str) -> Frr {
    Frr::start(ns, &["mgmtd", "babeld"], conf)
}

#[test]
fn with_frr() {
    if !available() || !has_ipv6() || !has_frr() {
        return;
    }
    let [a, b, c] = row();
    let ha = Host::start(&a, MODULES, &conf(""));
    let hc = Host::start(&c, MODULES, &conf(""));
    let f = frr(&b, &conf(""));
    eventually("routes through FRR", 20, || has_net(&a, 3) && has_net(&c, 1));
    ping(&a);
    let t = f.vtysh(&["show babel route"]);
    assert!(t.lines().any(|l| l.starts_with("10.9.3.0/24 metric 96 refmetric 0 id ") && l.contains("(installed)")), "{t}");
    let t = f.vtysh(&["show babel neighbor"]);
    assert!(t.lines().filter(|l| l.contains(" rxcost 96 txcost 96 ")).count() == 2, "{t}");
    let t = ha.show("show babel route 10.9.3.0/24");
    assert!(t.starts_with("10.9.3.0/24 metric 192 refmetric 96 "), "{t}");
    // The end of a network, and its return.
    c.ip("link set stub down");
    eventually("no network", 5, || !has(&a, "10.9.3.0/24"));
    c.sh("ip link set stub up; ip addr replace 2001:db8:3::1/64 dev stub nodad");
    eventually("the networks again", 15, || has_net(&a, 3));
    // With round trip times.
    ha.conf("interface eth0\n babel enable-timestamps");
    f.vtysh(&["configure terminal", "interface eth0", "babel enable-timestamps"]);
    eventually("round trip times", 10, || ha.show("show babel neighbor").lines().any(|l| !l.contains(" rtt 0.000 ")) && f.vtysh(&["show babel neighbor"]).lines().any(|l| l.contains(" rtt ") && !l.contains(" rtt 0.000 ")));
    // We start again, then FRR does.
    drop(hc);
    eventually("goodbye", 5, || !has(&a, "10.9.3.0/24"));
    let _hc = Host::start(&c, MODULES, &conf(""));
    eventually("the networks again", 20, || has_net(&a, 3) && has_net(&c, 1));
    drop(f);
    eventually("no routes", 15, || !has(&a, "10.9.3.0/24") && !has(&c, "10.9.1.0/24"));
    let _f = frr(&b, &conf(""));
    eventually("routes through FRR again", 20, || has_net(&a, 3) && has_net(&c, 1));
}

/// Two ways, and the better one breaks. The other one has to be made feasible first.
#[test]
fn two_ways_with_frr() {
    if !available() || !has_ipv6() || !has_frr() {
        return;
    }
    let n = ["a", "b", "c", "d"].map(Ns::new);
    let [a, b, c, d] = &n;
    link((a, "eth0", "10.0.1.1/24"), (b, "eth0", "10.0.1.2/24"));
    link((a, "eth1", "10.0.2.1/24"), (c, "eth0", "10.0.2.3/24"));
    link((b, "eth1", "10.0.3.2/24"), (d, "eth0", "10.0.3.4/24"));
    link((c, "eth1", "10.0.4.3/24"), (d, "eth1", "10.0.4.4/24"));
    behind(a, 1);
    let _a = Host::start(a, MODULES, &conf(""));
    let _b = Host::start(b, MODULES, &conf(""));
    let slow = conf("").replace(" babel wired\n", " babel wired\n babel rxcost 500\n");
    let _c = frr(c, &slow);
    let hd = Host::start(d, MODULES, &slow.replacen(" babel rxcost 500\n", "", 1));
    let via = |x: &str| d.ip("route show 10.9.1.0/24").contains(x);
    eventually("the route through b", 20, || via("10.0.3.2"));
    // FRR may first have taken the way through d, and leaves it only for one that has proved
    // itself for about half a minute.
    eventually("the other way", 90, || hd.show("show babel route 10.9.1.0/24").lines().count() == 2);
    b.ip("link set eth0 down");
    eventually("the route through FRR", 20, || via("10.0.4.3"));
    b.ip("link set eth0 up");
    // Likewise.
    eventually("the better way", 90, || via("10.0.3.2"));
}
