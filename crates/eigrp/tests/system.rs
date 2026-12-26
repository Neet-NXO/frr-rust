//! EIGRP over real sockets, between ourselves and with the original FRR.

use std::time::Duration;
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
    let u = Unnoticed::start(&[&a, &b, &c], &[(&a, "-I 10.9.1.1 10.9.3.1")]);
    h.replace(&eigrp::MODULE);
    std::thread::sleep(Duration::from_secs(6));
    u.end();
    assert!(b.ip("route show table 10").contains("10.9.3.0/24") && !has(&b, "10.9.3.0/24"));
    assert_eq!(h.show("show ip eigrp topology"), " EIGRP Routing Process not enabled\n");
    assert!(h.show("show ip eigrp vrf RED topology").contains("10.9.3.0/24"));
    b.ip("link del RED");
    eventually("disabled", 3, || h.show("show ip eigrp vrf RED topology") == " EIGRP Routing Process not enabled\n");
    vrf();
    eventually("routes again", 10, || b.ip("route show table 10").contains("10.9.3.0/24"));
}

/// How long the neighbors have been up, in seconds.
fn uptimes(h: &Host) -> Vec<u32> {
    let time = |w: &str| w.split(':').try_fold(0, |s, x| Some(s * 60 + x.parse::<u32>().ok()?));
    let t = h.show("show ip eigrp neighbors");
    t.lines().filter(|l| l.contains(" eth")).map(|l| l.split_whitespace().filter(|w| w.contains(':')).find_map(time).unwrap_or_else(|| panic!("{t}"))).collect()
}

/// New processes take over from old ones, or try to, and the neighbors and the kernel notice
/// nothing.
#[test]
fn handover() {
    if !available() {
        return;
    }
    let [a, b, c] = row();
    let all = conf(&auth("hmac-sha-256", "secret"));
    let ha = Host::start(&a, MODULES, &all);
    let own = "router eigrp 1\n redistribute static\n redistribute kernel metric 1000 100 255 1 1500\nexit\nip route 172.16.0.0/16 blackhole\ninterface eth0\n ip summary-address eigrp 1 10.128.0.0/9\nexit\n";
    let hb = Host::start(&b, MODULES, &format!("{all}{own}"));
    let hc = Host::start(&c, MODULES, &all);
    eventually("routes", 8, || has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24") && has(&a, "172.16.0.0/16"));
    // Longer than the hold time.
    std::thread::sleep(Duration::from_secs(4));
    let before = [&ha, &hb, &hc].map(uptimes);
    let topology = hb.show("show ip eigrp topology");
    let u = Unnoticed::start(&[&a, &b, &c], &[(&a, "-I 10.9.1.1 10.9.3.1")]);
    for _ in 0..3 {
        hb.replace(&eigrp::MODULE);
        assert_eq!(hb.show("show ip eigrp topology"), topology);
        std::thread::sleep(Duration::from_secs(1));
    }
    // It takes long; one fails, the other does not.
    for r in [Err("no".to_string()), Ok(())] {
        let done = hb.try_replace(&eigrp::MODULE, || {
            std::thread::sleep(Duration::from_secs(5));
            r.clone()
        });
        assert_eq!(done.map(drop), r);
        std::thread::sleep(Duration::from_secs(4));
    }
    eprintln!("{} pings answered", u.end());
    assert_eq!(hb.show("show ip eigrp topology"), topology);
    for (before, after) in before.iter().zip([&ha, &hb, &hc].map(uptimes)) {
        assert!(before.len() == after.len() && before.iter().zip(&after).all(|(b, a)| a - b >= 20), "{before:?} {after:?}");
    }

    // What changes just then is not lost, whoever tells it.
    hb.try_replace(&eigrp::MODULE, || {
        b.ip("addr add 10.9.9.1/24 dev eth1");
        b.ip("route add 172.20.0.0/16 via 10.0.2.77");
        c.ip("addr add 10.9.4.1/24 dev stub");
        std::thread::sleep(Duration::from_millis(500));
        Ok(())
    }).unwrap();
    // The next one begins before this one has heard of it.
    hb.replace(&eigrp::MODULE);
    eventually("new routes", 3, || ["10.9.9.0/24", "172.20.0.0/16", "10.9.4.0/24"].iter().all(|p| has(&a, p)));
    hb.try_replace(&eigrp::MODULE, || {
        b.ip("addr del 10.9.9.1/24 dev eth1");
        b.ip("route del 172.20.0.0/16");
        c.ip("link set stub down");
        Ok(())
    }).unwrap();
    eventually("no routes", 3, || !["10.9.9.0/24", "172.20.0.0/16", "10.9.3.0/24", "10.9.4.0/24"].iter().any(|p| has(&a, p)));
    assert!(has(&a, "172.16.0.0/16") && uptimes(&ha)[0] > 20);
    // The last one says goodbye, as the first would have.
    drop(hb);
    eventually("goodbye", 2, || !has(&a, "172.16.0.0/16"));
}

/// After a crash the routes stay until the neighbors have told them again. Others go.
#[test]
fn after_a_crash() {
    if !available() {
        return;
    }
    let [a, b, c] = row();
    let _c = Host::start(&c, MODULES, &conf(""));
    let h = Host::start(&b, MODULES, "");
    h.crashed(rib_api::Proto::Eigrp, 90, &b, &[("10.9.3.0/24", "10.0.2.3", "eth1"), ("10.9.5.0/24", "10.0.2.3", "eth1")]);
    eventually("old routes", 3, || has(&b, "10.9.3.0/24") && has(&b, "10.9.5.0/24"));
    c.ip("route add 10.0.1.0/24 via 10.0.2.2");
    a.ip("route add 10.9.3.0/24 via 10.0.1.2");
    let u = Unnoticed::start(&[], &[(&a, "-I 10.0.1.1 10.9.3.1")]);
    h.conf(&conf(""));
    std::thread::sleep(Duration::from_secs(50));
    assert!(has(&b, "10.9.5.0/24"));
    // One that takes over goes on with it.
    h.replace(&eigrp::MODULE);
    eventually("no old route", 15, || !has(&b, "10.9.5.0/24"));
    assert!(has(&b, "10.9.3.0/24"));
    u.end();
}

/// The process has taken the place of another one long ago, when there was nothing to do.
#[test]
fn begins_later() {
    if !available() {
        return;
    }
    let [a, b, _c] = row();
    let _a = Host::start(&a, MODULES, &conf(""));
    let h = Host::start(&b, MODULES, "");
    h.replace(&eigrp::MODULE);
    h.conf("router eigrp 1\n network 10.0.0.0/8\n");
    eventually("routes", 8, || has(&b, "10.9.1.0/24") && has(&a, "10.0.2.0/24"));
}
