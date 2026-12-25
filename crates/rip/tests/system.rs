//! RIP and RIPng over real sockets, between ourselves and with the original FRR.

use std::time::Duration;
use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&rip::RIP, &rip::RIPNG];

/// a - b - c, with a network behind a and c.
fn row() -> [Ns; 3] {
    let n = ["a", "b", "c"].map(Ns::new);
    link(
        (&n[0], "eth0", "10.0.1.1/24"),
        (&n[1], "eth0", "10.0.1.2/24"),
    );
    link(
        (&n[1], "eth1", "10.0.2.2/24"),
        (&n[2], "eth0", "10.0.2.3/24"),
    );
    for (n, net) in [(&n[0], 1), (&n[2], 3)] {
        n.sh(&format!("ip link add stub type veth peer name far; ip link set far up; ip addr add 10.9.{net}.1/24 dev stub; ip link set stub up"));
    }
    n[1].sh("sysctl -qw net.ipv4.ip_forward=1");
    if has_ipv6() {
        n[0].ip("addr add 2001:db8:1::1/64 dev stub nodad");
        n[2].ip("addr add 2001:db8:3::1/64 dev stub nodad");
        n[1].sh("sysctl -qw net.ipv6.conf.all.forwarding=1");
    }
    n
}

const FAST: &str = " timers basic 5 15 10\n";

fn conf(extra: &str) -> String {
    format!("router rip\n network 10.0.0.0/8\n{FAST}exit\nrouter ripng\n network eth0\n network eth1\n network stub\n{FAST}exit\n{extra}")
}

/// FRR passes the configuration of ripd on from mgmtd.
fn frr(ns: &Ns, conf: &str) -> Frr {
    if has_ipv6() {
        return Frr::start(ns, &["mgmtd", "ripd", "ripngd"], conf);
    }
    // It refuses RIPng without IPv6.
    let (before, rest) = conf.split_once("router ripng\n").unwrap();
    Frr::start(
        ns,
        &["mgmtd", "ripd"],
        &format!("{before}{}", rest.split_once("exit\n").unwrap().1),
    )
}

fn has(ns: &Ns, route: &str) -> bool {
    let v = if route.contains(':') { "-6" } else { "-4" };
    ns.sh(&format!("ip {v} route show"))
        .lines()
        .any(|l| l.starts_with(route) && !l.contains(" proto kernel "))
}

#[test]
fn between_ourselves() {
    if !available() {
        return;
    }
    let [a, b, c] = row();
    let ha = Host::start(&a, MODULES, &conf(""));
    let hb = Host::start(&b, MODULES, &conf(""));
    let hc = Host::start(&c, MODULES, &conf(""));
    eventually("routes", 12, || {
        has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24")
    });
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    if has_ipv6() {
        eventually("IPv6 routes", 12, || {
            has(&a, "2001:db8:3::/64") && has(&c, "2001:db8:1::/64")
        });
        a.sh("ping -c1 -W2 -I 2001:db8:1::1 2001:db8:3::1");
    }
    assert!(hb.show("show ip rip status").contains("10.0.1.1 "));
    // New networks are announced at once, as are lost ones.
    c.ip("addr add 10.9.4.1/24 dev stub");
    eventually("a new network", 7, || has(&a, "10.9.4.0/24"));
    c.ip("link set stub down");
    eventually("no networks", 7, || {
        !has(&a, "10.9.4.0/24") && !has(&a, "10.9.3.0/24")
    });
    c.ip("link set stub up");
    eventually("the network again", 7, || has(&a, "10.9.3.0/24"));

    // Clearing makes no lasting difference.
    ha.show("clear ip rip");
    eventually("routes after clearing", 7, || has(&a, "10.9.3.0/24"));

    // Stopping says goodbye.
    drop(hc);
    eventually("goodbye", 7, || !has(&a, "10.9.3.0/24"));
    ha.conf("no router rip\nno router ripng");
    eventually("no routes", 3, || !has(&a, "10.0.2.0/24"));
    assert!(!a.sh("cat /proc/net/udp").contains(":0208 "));
    assert_eq!(ha.show("show ip rip"), "% RIP instance not found\n");
    ha.conf(&conf(""));
    eventually("routes again", 12, || has(&a, "10.0.2.0/24"));
    ha.conf("router rip\n no network 10.0.0.0/8");
    eventually("no routes", 3, || !has(&a, "10.0.2.0/24"));
}

#[test]
fn with_frr() {
    if !available() || !has_frr() {
        return;
    }
    let [a, b, c] = row();
    let auth = "interface eth0
 ip rip authentication mode md5 auth-length old-ripd
 ip rip authentication string secret
exit
interface eth1
 ip rip authentication mode text
 ip rip authentication string plain
exit
";
    let _a = Host::start(&a, MODULES, &conf(auth));
    let b_frr = frr(&b, &conf(auth));
    let hc = Host::start(&c, MODULES, &conf(&auth.replace("eth1", "x").replace("eth0", "y").replace("interface x", "interface eth0").replace("interface y\n ip rip authentication mode md5 auth-length old-ripd\n ip rip authentication string secret\nexit\n", "")));
    eventually("routes through FRR", 20, || {
        has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24")
    });
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    let t = b_frr.vtysh(&["show ip rip"]);
    assert!(
        t.contains("R(n) 10.9.1.0/24        10.0.1.1              2 10.0.1.1")
            && t.contains("R(n) 10.9.3.0/24        10.0.2.3 "),
        "{t}"
    );
    if has_ipv6() {
        eventually("IPv6 routes through FRR", 20, || {
            has(&a, "2001:db8:3::/64") && has(&c, "2001:db8:1::/64")
        });
        a.sh("ping -c1 -W2 -I 2001:db8:1::1 2001:db8:3::1");
    }
    // A wrong password. The routes time out.
    hc.conf("interface eth0\n ip rip authentication string other");
    eventually("no routes", 30, || {
        !has(&a, "10.9.3.0/24") && !has(&c, "10.9.1.0/24")
    });
}

/// Without what differs between two runs.
fn normal(s: &str) -> String {
    let time = regex_like;
    s.lines()
        .map(|l| l.split_inclusive(' ').map(time).collect::<String>() + "\n")
        .collect()
}

/// Times, and the seconds until the next update.
fn regex_like(w: &str) -> String {
    let t = w.trim_end();
    if t.contains(':') && t.chars().all(|c| c.is_ascii_digit() || c == ':') && t != "::" {
        return w.replace(t, "TIME");
    }
    w.to_string()
}

#[test]
fn same_displays() {
    if !available() || !has_frr() {
        return;
    }
    let [a, b, c] = row();
    let _a = Host::start(&a, MODULES, &conf(""));
    let _c = Host::start(&c, MODULES, &conf(""));
    b.sh("ip route add 172.20.0.0/16 via 10.0.2.77 metric 5");
    let mut text = conf("access-list A seq 5 permit any\n").replacen(
        "10.0.0.0/8\n",
        "10.0.0.0/8\n redistribute kernel metric 3\n default-information originate\n route 192.168.7.0/24\n distribute-list A out eth0\n passive-interface stub\n version 2\n distance 7 10.1.0.0/16 A\n",
        1,
    );
    if has_ipv6() {
        b.sh("ip route add 2001:db8:20::/48 via 2001:db8::9 dev eth1 onlink || ip route add blackhole 2001:db8:20::/48");
        text = text.replace("router ripng\n", "router ripng\n redistribute kernel\n aggregate-address 2001:db8::/44\n default-information originate\n route 2001:db9::/48\n");
    }
    let mut cmds = vec!["show ip rip", "show ip rip status"];
    if has_ipv6() {
        cmds.extend(["show ipv6 ripng", "show ipv6 ripng status"]);
    }
    let there = |t: &str| {
        let v6 = !has_ipv6() || t.contains("2001:db8:1::/64") && t.contains("2001:db8:3::/64");
        t.contains("10.9.1.0/24") && t.contains("10.9.3.0/24") && t.contains("172.20.0.0/16") && v6
    };
    let theirs = {
        let f = frr(&b, &text);
        eventually("routes in FRR", 20, || there(&f.vtysh(&cmds)));
        cmds.iter()
            .map(|c| normal(&f.vtysh(&[c])))
            .collect::<Vec<_>>()
    };
    let h = Host::start(&b, MODULES, &text);
    eventually("routes", 20, || {
        there(&cmds.iter().map(|c| h.show(c)).collect::<String>())
    });
    let ours: Vec<String> = cmds.iter().map(|c| normal(&h.show(c))).collect();
    for ((c, t), o) in cmds.iter().zip(&theirs).zip(&ours) {
        let skip = |s: &str| {
            s.lines()
                .filter(|l| !l.contains("next due in") && !l.contains(" lo "))
                .map(|l| format!("{l}\n"))
                .collect::<String>()
        };
        assert!(skip(t) == skip(o), "{c}\n--- FRR\n{t}\n--- ours\n{o}");
    }
}

#[test]
fn in_a_vrf() {
    if !available()
        || sh("ip link add frrtprobe type vrf table 77 && ip link del frrtprobe").is_err()
        || !can(module_api::kernel::Feature::VrfGroups)
    {
        return;
    }
    let [a, b, c] = row();
    b.ip("link add RED type vrf table 10");
    b.sh("ip link set RED up; ip link set eth0 master RED; ip link set eth1 master RED");
    let _a = Host::start(&a, MODULES, &conf(""));
    let _c = Host::start(&c, MODULES, &conf(""));
    let h = Host::start(
        &b,
        MODULES,
        &conf("")
            .replace("router rip\n", "router rip vrf RED\n")
            .replace("router ripng\n", "router ripng vrf RED\n"),
    );
    eventually("routes through the VRF", 15, || {
        has(&a, "10.9.3.0/24") && has(&c, "2001:db8:1::/64")
    });
    a.sh("ping -c1 -W2 -I 10.9.1.1 10.9.3.1");
    eventually("the other ways", 15, || has(&a, "2001:db8:3::/64") && has(&c, "10.9.1.0/24"));
    let u = Unnoticed::start(&[&a, &b, &c], &[(&a, "-I 10.9.1.1 10.9.3.1"), (&a, "-I 2001:db8:1::1 2001:db8:3::1")]);
    h.replace(&rip::RIP);
    h.replace(&rip::RIPNG);
    std::thread::sleep(Duration::from_secs(16));
    u.end();
    assert!(b.ip("route show table 10").contains("10.9.3.0/24") && !has(&b, "10.9.3.0/24"));
    assert_eq!(h.show("show ip rip"), "% RIP instance not found\n");
    assert!(h.show("show ip rip vrf RED").contains("10.9.3.0/24"));
    // Without having been asked for it.
    c.ip("addr add 2001:db8:4::1/64 dev stub nodad");
    eventually("a new network", 15, || b.ip("-6 route show table 10").contains("2001:db8:4::/64"));
    // The VRF goes and returns.
    b.ip("link del RED");
    eventually("disabled", 3, || {
        h.show("show ip rip vrf RED") == "% RIP instance is disabled\n"
    });
    b.ip("link add RED type vrf table 10");
    b.sh("ip link set RED up; ip link set eth0 master RED; ip link set eth1 master RED");
    eventually("routes again", 15, || {
        b.ip("route show table 10").contains("10.9.3.0/24")
    });
}

#[test]
fn with_bfd() {
    if !available() {
        return;
    }
    let [a, b, _c] = row();
    let slow = "router rip\n network 10.0.0.0/8\nexit\ninterface eth0\n ip rip bfd\nexit\n";
    let m: &[&dyn module_api::Module] = &[&bfd::MODULE, &rip::RIP];
    let ha = Host::start(&a, m, slow);
    let hb = Host::start(&b, m, slow);
    eventually("route", 12, || has(&a, "10.0.2.0/24"));
    eventually("session", 12, || {
        ha.show("show bfd peers brief").contains(" up")
    });
    // The next regular update, which still gets through, would bring the route back at once:
    // as with FRR, it is learned again. The first one is sent soon after the start.
    let quiet = || eventually("no update is due", 60, || {
        let t = hb.show("show ip rip status");
        let due = t.split("next due in ").nth(1).and_then(|t| t.split(' ').next()?.parse::<u32>().ok());
        due.is_some_and(|d| d > 13)
    });
    quiet();
    // New processes watch the same sessions. They are not down for a moment.
    let u = Unnoticed::start(&[&a, &b], &[]);
    let uptime = |h: &Host| h.show("show bfd peers").split("Uptime: ").nth(1).and_then(|t| t.split(' ').next()?.parse::<u32>().ok());
    let before = [&ha, &hb].map(|h| uptime(h).unwrap());
    ha.replace(&rip::RIP);
    hb.replace(&rip::RIP);
    std::thread::sleep(Duration::from_secs(2));
    assert!([&ha, &hb].iter().zip(before).all(|(h, b)| uptime(h).is_some_and(|u| u >= b + 2)));
    u.end();
    // Its packets to one address are lost, those to all are not: only BFD notices.
    b.sh("ip neigh replace 10.0.1.1 lladdr 02:00:00:00:00:99 nud permanent dev eth0");
    // Until the two have agreed on something faster, it takes three packets of one second. RIP
    // itself would need minutes.
    eventually("failure noticed", 10, || !has(&a, "10.0.2.0/24"));
    // The same while a new process begins.
    b.ip("neigh del 10.0.1.1 dev eth0");
    let up = || ha.show("show bfd peers brief").contains(" up");
    eventually("route", 60, || has(&a, "10.0.2.0/24") && up());
    quiet();
    ha.try_replace(&rip::RIP, || {
        b.sh("ip neigh replace 10.0.1.1 lladdr 02:00:00:00:00:99 nud permanent dev eth0");
        eventually("session down", 10, || !up());
        assert!(has(&a, "10.0.2.0/24"));
        Ok(())
    }).unwrap();
    eventually("failure noticed", 1, || !has(&a, "10.0.2.0/24"));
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
    h.replace(&rip::RIP);
    h.conf("router rip\n network 10.0.0.0/8\n");
    eventually("routes", 12, || has(&b, "10.9.1.0/24") && has(&a, "10.0.2.0/24"));
}

/// New processes take over from old ones, or try to, and the neighbors and the kernel notice
/// nothing.
#[test]
fn handover() {
    if !available() {
        return;
    }
    let [a, b, c] = row();
    let auth = "interface eth0\n ip rip authentication mode md5\n ip rip authentication string secret\nexit\n";
    let _a = Host::start(&a, MODULES, &conf(auth));
    let own = "router rip\n redistribute static metric 3\n redistribute kernel\n allow-ecmp 4\n offset-list A in 3 eth1\nexit\naccess-list A seq 5 permit any\nip route 172.16.0.0/16 blackhole\n";
    let hb = Host::start(&b, MODULES, &conf(&format!("{auth}{own}")));
    let _c = Host::start(&c, MODULES, &conf(""));
    let v6 = has_ipv6();
    eventually("routes", 12, || {
        has(&a, "10.9.3.0/24") && has(&c, "10.9.1.0/24") && has(&a, "172.16.0.0/16") && (!v6 || has(&a, "2001:db8:3::/64") && has(&c, "2001:db8:1::/64"))
    });
    let ping: &[_] = &[(&a, "-I 10.9.1.1 10.9.3.1"), (&a, "-I 2001:db8:1::1 2001:db8:3::1")];
    let u = Unnoticed::start(&[&a, &b, &c], if v6 { ping } else { &ping[..1] });
    let peers = || hb.show("show ip rip status").lines().filter(|l| l.contains("10.0.")).map(|l| l.split_whitespace().next().unwrap().to_string()).collect::<Vec<_>>();
    let before = peers();
    for _ in 0..3 {
        hb.replace(&rip::RIP);
        hb.replace(&rip::RIPNG);
        assert_eq!(peers(), before);
        std::thread::sleep(Duration::from_secs(2));
    }
    // One that fails, but not at once.
    let r = hb.try_replace(&rip::RIP, || {
        std::thread::sleep(Duration::from_secs(2));
        Err("no".into())
    });
    assert_eq!(r.unwrap_err(), "no");
    // Longer than it takes until a route times out.
    std::thread::sleep(Duration::from_secs(16));
    eprintln!("{} pings answered", u.end());

    // What changes just then is not lost.
    hb.try_replace(&rip::RIP, || {
        b.ip("addr add 10.9.9.1/24 dev eth1");
        b.ip("route add 172.20.0.0/16 via 10.0.2.77");
        Ok(())
    }).unwrap();
    // The next one begins before this one has heard of it.
    hb.replace(&rip::RIP);
    eventually("new routes", 7, || has(&a, "10.9.9.0/24") && has(&a, "172.20.0.0/16"));
    hb.try_replace(&rip::RIP, || {
        b.ip("addr del 10.9.9.1/24 dev eth1");
        b.ip("route del 172.20.0.0/16");
        c.ip("link set stub down");
        Ok(())
    }).unwrap();
    eventually("no routes", 7, || !has(&a, "10.9.9.0/24") && !has(&a, "172.20.0.0/16") && !has(&a, "10.9.3.0/24"));
    assert!(has(&a, "172.16.0.0/16"));
    // The last one says goodbye, as the first would have.
    drop(hb);
    eventually("goodbye", 7, || !has(&a, "172.16.0.0/16"));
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
    h.crashed(rib_api::Proto::Rip, 120, &b, &[("10.9.3.0/24", "10.0.2.3", "eth1"), ("10.9.5.0/24", "10.0.2.3", "eth1")]);
    eventually("old routes", 3, || has(&b, "10.9.3.0/24") && has(&b, "10.9.5.0/24"));
    c.ip("route add 10.0.1.0/24 via 10.0.2.2");
    a.ip("route add 10.9.3.0/24 via 10.0.1.2");
    let u = Unnoticed::start(&[], &[(&a, "-I 10.0.1.1 10.9.3.1")]);
    h.conf(&conf(""));
    std::thread::sleep(Duration::from_secs(50));
    assert!(has(&b, "10.9.5.0/24"));
    // One that takes over goes on with it.
    h.replace(&rip::RIP);
    eventually("no old route", 15, || !has(&b, "10.9.5.0/24"));
    assert!(has(&b, "10.9.3.0/24"));
    u.end();
}
