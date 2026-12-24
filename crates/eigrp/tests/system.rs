//! EIGRP over real sockets, between ourselves and with the original FRR.

use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&eigrp::MODULE];
const FAST: &str = " ip hello-interval eigrp 1\n ip hold-time eigrp 3\nexit\n";

/// a - b - c, with a network behind a and c.
fn row() -> [Ns; 3] {
    let n = ["a", "b", "c"].map(Ns::new);
    link((&n[0], "eth0", "10.0.1.1/24"), (&n[1], "eth0", "10.0.1.2/24"));
    link((&n[1], "eth1", "10.0.2.2/24"), (&n[2], "eth0", "10.0.2.3/24"));
    for (n, net) in [(&n[0], 1), (&n[2], 3)] {
        n.sh(&format!("ip link add stub type veth peer name far; ip link set far up; ip addr add 10.9.{net}.1/24 dev stub; ip link set stub up"));
    }
    n[1].sh("sysctl -qw net.ipv4.ip_forward=1");
    n
}

fn conf(extra: &str) -> String {
    format!("interface eth0\n{FAST}interface eth1\n{FAST}router eigrp 1\n network 10.0.0.0/8\nexit\n{extra}")
}

fn has(ns: &Ns, route: &str) -> bool {
    ns.sh("ip -4 route show").lines().any(|l| l.starts_with(route) && !l.contains(" proto kernel "))
}

fn auth(mode: &str, key: &str) -> String {
    let i = |i| format!("interface {i}\n ip authentication mode eigrp 1 {mode}\n ip authentication key-chain eigrp 1 K\nexit\n");
    format!("key chain K\n key 1\n  key-string {key}\n exit\nexit\n{}{}", i("eth0"), i("eth1"))
}

/// FRR refuses statements about interfaces that do not run EIGRP yet, so they come later.
fn frr(ns: &Ns, conf: &str) -> Frr {
    let (mut first, mut later, mut inside) = (String::new(), vec!["configure terminal"], false);
    for l in conf.lines() {
        inside |= l.starts_with("interface ");
        if inside {
            later.push(l.trim());
        } else {
            first += &format!("{l}\n");
        }
        inside &= l != "exit";
    }
    let f = Frr::start(ns, &["eigrpd"], &first);
    eventually("interfaces in FRR", 10, || f.vtysh(&["show ip eigrp interfaces"]).contains("eth1"));
    let t = f.vtysh(&later);
    assert!(!t.contains('%'), "{t}");
    f
}

#[test]
fn between_ourselves() {
    if !available() {
        return;
    }
    let [a, b, c] = row();
    let ha = Host::start(&a, MODULES, &conf(&auth("hmac-sha-256", "secret")));
    let hb = Host::start(&b, MODULES, &conf(&auth("hmac-sha-256", "secret")));
    let hc = Host::start(&c, MODULES, &conf(&auth("hmac-sha-256", "secret")));
    eventually("routes", 8, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    let t = ha.show("show ip eigrp topology");
    assert!(t.contains("EIGRP Topology Table for AS(1)/ID(10.9.1.1)"), "{t}");
    assert!(t.contains("\nP  10.9.3.0/24, 1 successors, FD is 33280, serno: ") && t.contains("\n       via 10.0.1.2 (33280/30720), eth0\n"), "{t}");
    assert!(t.contains("\n       via Connected, stub\n"), "{t}");
    let t = hb.show("show ip eigrp neighbors detail");
    assert!(t.contains("0   10.0.1.1          eth0 ") && t.contains("1   10.0.2.3          eth1 ") && t.contains(", Up\n"), "{t}");
    let t = hb.show("show ip eigrp interfaces");
    assert!(t.lines().any(|l| l.split_whitespace().take(4).collect::<Vec<_>>() == ["eth1", "100000", "10", "1"]), "{t}");
    // Changes are known at once.
    c.ip("link set stub down");
    eventually("no network", 2, || !has(&a, "10.9.3.0/24"));
    c.ip("link set stub up");
    eventually("the network again", 2, || has(&a, "10.9.3.0/24"));
    // Another cost, a filter and a summary.
    hb.conf("interface eth1\n delay 100");
    eventually("the metric", 2, || a.ip("route show 10.9.3.0/24").contains("metric") || ha.show("show ip eigrp topology 10.9.3.0/24").contains("total delay is 1200 "));
    hb.conf("ip prefix-list L seq 5 deny 10.9.3.0/24\nip prefix-list L seq 10 permit any\nrouter eigrp 1\n distribute-list prefix L out eth0");
    eventually("no network", 2, || !has(&a, "10.9.3.0/24") && has(&a, "10.0.2.0/24"));
    hb.conf("router eigrp 1\n no distribute-list prefix L out eth0");
    eventually("the network again", 2, || has(&a, "10.9.3.0/24"));
    hb.conf("interface eth0\n ip summary-address eigrp 1 10.9.0.0/16");
    eventually("a summary", 2, || !has(&a, "10.9.3.0/24") && has(&a, "10.9.0.0/16"));
    assert!(b.sh("ip route show type blackhole").contains("10.9.0.0/16"));
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    hb.conf("interface eth0\n no ip summary-address eigrp 1 10.9.0.0/16");
    eventually("the network again", 2, || has(&a, "10.9.3.0/24") && !has(&a, "10.9.0.0/16"));
    // Routes of others.
    c.sh("ip route add 172.20.0.0/16 via 10.9.3.77");
    hc.conf("router eigrp 1\n redistribute kernel");
    eventually("an external route", 3, || has(&a, "172.20.0.0/16"));
    c.sh("ip route del 172.20.0.0/16");
    eventually("no external route", 3, || !has(&a, "172.20.0.0/16"));
    // Another password: silence until it is the same again.
    hc.conf("key chain K\n key 1\n  key-string other");
    eventually("no neighbor", 6, || !has(&a, "10.9.3.0/24"));
    hc.conf("key chain K\n key 1\n  key-string secret");
    eventually("the network again", 6, || has(&a, "10.9.3.0/24"));
    assert_eq!(hb.show("clear ip eigrp neighbors eth1 soft"), "Neighbor 10.0.2.3 (eth1) is resync: manually cleared\n");
    assert_eq!(hb.show("clear ip eigrp neighbors 10.0.2.3"), "Neighbor 10.0.2.3 (eth1) is down: manually cleared\n");
    eventually("the network again", 6, || has(&a, "10.9.3.0/24"));
    // Stopping says goodbye.
    drop(hc);
    eventually("goodbye", 2, || !has(&a, "10.9.3.0/24"));
    ha.conf("no router eigrp 1");
    eventually("no routes", 3, || !has(&a, "10.0.2.0/24"));
    assert_eq!(ha.show("show ip eigrp topology"), " EIGRP Routing Process not enabled\n");
    ha.conf(&conf(""));
    eventually("routes again", 6, || has(&a, "10.0.2.0/24"));
}

#[test]
fn with_frr() {
    if !available() || !has_frr() {
        return;
    }
    let [a, b, c] = row();
    let ha = Host::start(&a, MODULES, &conf(""));
    let hc = Host::start(&c, MODULES, &conf(""));
    let f = frr(&b, &conf(""));
    eventually("routes through FRR", 20, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    let t = f.vtysh(&["show ip eigrp topology"]);
    assert!(t.contains("P  10.9.3.0/24, 1 successors, FD is 30720,") && t.contains("via 10.0.2.3 (30720/28160), eth1"), "{t}");
    assert!(ha.show("show ip eigrp topology").contains("P  10.9.3.0/24, 1 successors, FD is 33280,"));
    // FRR 10.7.1 ignores all news of longer or lost ways, so this has to be a new network.
    c.ip("addr add 10.9.4.1/24 dev stub");
    eventually("a new network", 5, || has(&a, "10.9.4.0/24"));
    assert_eq!(ha.show("clear ip eigrp neighbors soft"), "Neighbor 10.0.1.2 (eth0) is resync: manually cleared\n");
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert!(has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    // Clearing on either side.
    assert_eq!(ha.show("clear ip eigrp neighbors"), "Neighbor 10.0.1.2 (eth0) is down: manually cleared\n");
    eventually("the network again", 15, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    f.vtysh(&["clear ip eigrp neighbors"]);
    std::thread::sleep(std::time::Duration::from_secs(4));
    eventually("the network again", 15, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    // FRR starts again.
    drop(f);
    eventually("no routes", 8, || !has(&a, "10.9.3.0/24") && !has(&c, "10.9.1.0/24"));
    let f = frr(&b, &conf(""));
    eventually("routes through FRR again", 20, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    drop((f, ha, hc));

    // With MD5: we accept what FRR says. It accepts nothing, not even from another FRR,
    // because it includes the IP header when it checks.
    let ha = Host::start(&a, MODULES, &conf(&auth("md5", "secret")));
    let _f = frr(&b, &conf(&auth("md5", "secret")));
    eventually("signed hellos of FRR", 8, || ha.show("show ip eigrp neighbors detail").contains("Version 10.7/1.2,"));
    ha.conf("key chain K\n key 1\n  key-string other");
    eventually("no neighbor", 8, || !ha.show("show ip eigrp neighbors").contains("10.0.1.2"));
}

/// Two ways, and the better one breaks.
#[test]
fn two_ways_with_frr() {
    if !available() || !has_frr() {
        return;
    }
    let n = ["a", "b", "c", "d"].map(Ns::new);
    let [a, b, c, d] = &n;
    link((a, "eth0", "10.0.1.1/24"), (b, "eth0", "10.0.1.2/24"));
    link((a, "eth1", "10.0.2.1/24"), (c, "eth0", "10.0.2.3/24"));
    link((b, "eth1", "10.0.3.2/24"), (d, "eth0", "10.0.3.4/24"));
    link((c, "eth1", "10.0.4.3/24"), (d, "eth1", "10.0.4.4/24"));
    a.ip("link add stub type veth peer name far");
    a.sh("ip link set far up; ip addr add 10.9.1.1/24 dev stub; ip link set stub up");
    let _a = Host::start(a, MODULES, &conf(""));
    let _b = frr(b, &conf(""));
    let _c = Host::start(c, MODULES, &conf("interface eth0\n delay 500\nexit\n"));
    let hd = Host::start(d, MODULES, &conf(""));
    let via = |x: &str| d.ip("route show 10.9.1.0/24").contains(x);
    eventually("the route through FRR", 20, || via("10.0.3.2") && !via("10.0.4.3"));
    d.ip("link set eth0 down");
    eventually("the other way", 10, || via("10.0.4.3") && !via("10.0.3.2"));
    let t = hd.show("show ip eigrp topology 10.9.1.1");
    assert!(t.contains("P  10.9.1.0/24, 1 successors"), "{t}");
    d.ip("link set eth0 up");
    eventually("the better way", 20, || via("10.0.3.2") && !via("10.0.4.3"));
}

#[test]
fn in_a_vrf() {
    if !available() || !have("VRF", sh("ip link add frrtprobe type vrf table 77 && ip link del frrtprobe").is_ok()) {
        return;
    }
    if !can(module_api::kernel::Feature::VrfGroups) {
        return;
    }
    let [a, b, c] = row();
    let vrf = || {
        b.ip("link add RED type vrf table 10");
        b.sh("ip link set RED up; ip link set eth0 master RED; ip link set eth1 master RED");
    };
    vrf();
    let _a = Host::start(&a, MODULES, &conf(""));
    let _c = Host::start(&c, MODULES, &conf(""));
    let h = Host::start(&b, MODULES, &conf("").replace("eigrp 1\n network", "eigrp 1 vrf RED\n network"));
    eventually("routes through the VRF", 10, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24"));
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    assert!(b.ip("route show table 10").contains("10.9.3.0/24") && !has(&b, "10.9.3.0/24"));
    assert_eq!(h.show("show ip eigrp topology"), " EIGRP Routing Process not enabled\n");
    assert!(h.show("show ip eigrp vrf RED topology").contains("10.9.3.0/24"));
    b.ip("link del RED");
    eventually("disabled", 3, || h.show("show ip eigrp vrf RED topology") == " EIGRP Routing Process not enabled\n");
    vrf();
    eventually("routes again", 10, || b.ip("route show table 10").contains("10.9.3.0/24"));
}
