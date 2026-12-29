//! Tests against the real kernel, each in a network namespace of its own.
//!
//! They need root and `ip`, and are skipped without. Parts that need IPv6 or VRF
//! support are skipped if the kernel lacks it, unless ZEBRA_TEST_ALL is set.
//!
//! With ZEBRA_TEST_IPC the clients come through a socket. With ZEBRA_TEST_HANDOVER, moreover,
//! the RIB is replaced by a successor again and again: see [`router`].

mod router;
mod successor;

use rib_api::*;
use router::{Handle, Zebra};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};
use zebra::Options;

/// Run `ip` with the words of `args`. Panics if it fails.
fn ip(args: &str) -> String {
    let o = Command::new("ip").args(args.split_whitespace()).output().expect("running ip");
    assert!(o.status.success(), "ip {args}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn ip_ok(args: &str) -> bool {
    Command::new("ip").args(args.split_whitespace()).output().is_ok_and(|o| o.status.success())
}

/// Older kernels refuse while the interface is up.
fn rename(old: &str, new: &str) {
    if !ip_ok(&format!("link set {old} name {new}")) {
        ip(&format!("link set {old} down"));
        ip(&format!("link set {old} name {new}"));
        ip(&format!("link set {new} up"));
    }
}

fn can(f: module_api::kernel::Feature) -> bool {
    static MISSING: std::sync::OnceLock<Vec<module_api::kernel::Feature>> = std::sync::OnceLock::new();
    have(f.title(), !MISSING.get_or_init(zebra::probe::missing).contains(&f))
}

/// Move this thread to a new network namespace. False: skip the test.
fn isolate() -> bool {
    if nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).is_err() {
        assert!(std::env::var_os("ZEBRA_TEST_ALL").is_none(), "cannot create a network namespace");
        eprintln!("skipped: needs root");
        return false;
    }
    // Distributions set this to 2, and it is inherited. Packets that come back through
    // another VRF would be dropped.
    for x in ["all", "default"] {
        let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{x}/rp_filter"), "0");
    }
    ip("link set lo up");
    true
}

fn have(what: &str, probe: bool) -> bool {
    assert!(probe || std::env::var_os("ZEBRA_TEST_ALL").is_none(), "the kernel lacks {what}");
    if !probe {
        eprintln!("skipped: the kernel lacks {what}");
    }
    probe
}

fn have_vrf() -> bool {
    can(module_api::kernel::Feature::Vrf)
}

fn have_v6() -> bool {
    have("IPv6", std::path::Path::new("/proc/sys/net/ipv6").exists())
}

/// Has the kernel next hop objects, and are they used?
fn have_objects() -> bool {
    can_objects() && !unwanted_objects()
}

fn can_objects() -> bool {
    !std::env::var("FRR_TEST_LACKS").is_ok_and(|v| v.contains("nexthop-objects")) && ip_ok("nexthop")
}

/// ZEBRA_TEST_INLINE is set: most tests with `no zebra nexthop kernel enable`.
fn unwanted_objects() -> bool {
    std::env::var_os("ZEBRA_TEST_INLINE").is_some()
}

/// What there is of them; older kernels do not even know the question.
fn next_hops() -> String {
    if have_objects() { ip("nexthop show") } else { String::new() }
}

#[track_caller]
fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    router::replace_all();
    let end = Instant::now() + Duration::from_secs(if slow() { 60 } else { 10 });
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// In a machine without hardware support everything takes longer, see tools/vmroot.sh.
fn slow() -> bool {
    std::env::var_os("FRR_TEST_SLOW").is_some_and(|v| !v.is_empty())
}

/// Long enough for a wrong reaction to happen.
fn wait() {
    router::replace_all();
    std::thread::sleep(Duration::from_millis(600));
}

fn start() -> (Zebra, Handle) {
    let z = Zebra::start(Options::default()).unwrap();
    let h = z.handle();
    if unwanted_objects() {
        conf(&h, "no zebra nexthop kernel enable");
    }
    (z, h)
}

#[track_caller]
fn conf(h: &Handle, lines: &str) {
    let mut s = zebra::config::Sections::default();
    for c in lines.lines().filter_map(|l| s.command(l)) {
        assert_eq!(h.run(&c), Ok(String::new()), "{c}");
    }
    router::replace_all();
}

/// Through a socket if ZEBRA_TEST_IPC is set, as from another process.
fn connect(h: &Handle, proto: Proto, sink: EventSink) -> Box<dyn RibClient> {
    if router::remote_clients() { ipc::connect(&h.socket(), proto, sink).unwrap() } else { h.connect(proto, sink).unwrap() }
}

fn bgp(h: &Handle) -> (Box<dyn RibClient>, Receiver<RibEvent>) {
    let (tx, rx) = channel();
    (connect(h, Proto::Bgp, Box::new(move |e| drop(tx.send(e)))), rx)
}

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn add(c: &dyn RibClient, vrf: VrfId, nhs: &[&str], prefixes: &[&str]) {
    let mut b = RouteBatch::new(vrf);
    let nhs = nhs.iter().map(|n| NextHop::gateway(n.parse().unwrap())).collect();
    let a = b.attrs(RouteAttrs::new(NextHopGroup::new(nhs, true), 20));
    prefixes.iter().for_each(|x| b.add(p(x), a));
    c.submit(b).unwrap();
}

const TWO_LINKS: &str = "interface a0\n type veth peer a1\n ip address 10.0.1.1/24\ninterface b0\n type veth peer b1\n ip address 10.0.2.1/24";

#[test]
fn addresses_follow_the_system() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface a0\n type veth peer a1\n ip address 10.0.0.1/24\n mtu 1400\n description to b");
    assert!(ip("addr show a0").contains("10.0.0.1/24 brd 10.0.0.255"));
    assert!(ip("link show a0").contains("mtu 1400"));
    assert!(ip("link show a0").contains("to b"));

    // Added outside: visible, but not made part of the configuration.
    ip("addr add 10.0.5.1/24 dev a0");
    eventually("system address", || h.run("show interface a0").unwrap().contains("10.0.5.1/24 (system)"));
    assert!(h.run("show ip route").unwrap().contains("C>* 10.0.5.0/24"));
    assert!(!h.run("show running-config").unwrap().contains("10.0.5.1"));

    // Changed outside: the configuration follows and does not fight back.
    ip("link set a0 mtu 1300");
    ip("addr del 10.0.0.1/24 dev a0");
    wait();
    let c = h.run("show running-config").unwrap();
    assert!(c.contains("mtu 1300") && !c.contains("10.0.0.1"), "{c}");
    assert!(!ip("addr show a0").contains("10.0.0.1"));
    let shown = |w: &str| h.run("show interface a0").unwrap().contains(w);
    assert!(shown("  Link downs:     0    last: (never)\n") && shown("  Interface Type VETH\n") && shown("  flags: <UP,LOWER_UP,BROADCAST,RUNNING,MULTICAST>\n"));
    ip("link set a0 down");
    eventually("counted", || shown("  Link downs:     1    last: 20") && shown("Interface a0 is down"));
    eventually("shutdown", || h.run("show running-config").unwrap().contains("a0\n type veth peer a1\n description to b\n mtu 1300\n shutdown"));

    rename("a0", "c0");
    eventually("rename", || h.run("show running-config").unwrap().contains("interface c0"));

    // Deleted outside.
    ip("link del c0");
    eventually("deletion", || !h.run("show running-config").unwrap().contains("interface c0"));
    assert!(!ip_ok("link show c0"));
}

#[test]
fn refused_settings_are_reported() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface a0\n type veth peer a1");
    let r = h.run("interface a0 mtu 10").unwrap();
    assert!(r.contains("cannot set MTU 10"), "{r}");
    assert!(h.run("interface a0 ip address 1.2.3.4/33").is_err());
    assert!(h.run("nonsense").is_err());
    assert!(h.run("show interface a0").unwrap().contains("Failed to set MTU 10"));
}

#[test]
fn ipv6_addresses_survive_a_link_flap() {
    if !isolate() || !have_v6() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface a0\n type veth peer a1\n ipv6 address 2001:db8::1/64\nipv6 route 2001:db9::/32 2001:db8::2");
    let installed = || ip("-6 route").contains("2001:db9::/32 ");
    eventually("route", installed);
    ip("link set a0 down");
    eventually("down", || !installed() && !ip("-6 addr show a0").contains("2001:db8::1"));
    ip("link set a0 up");
    eventually("back", || installed() && ip("-6 addr show a0").contains("2001:db8::1"));
    // In one go, faster than anyone can look.
    ip("link set a0 down up");
    ip("link set a0 down");
    ip("link set a0 up");
    eventually("back again", || installed() && ip("-6 addr show a0").contains("2001:db8::1"));
    ip("-6 addr del 2001:db8::1/64 dev a0");
    wait();
    assert!(!h.run("show running-config").unwrap().contains("2001:db8::1/64"));
}

#[test]
fn vrfs_are_real() {
    if !isolate() || !have_vrf() || !have_v6() {
        return;
    }
    let (_z, h) = start();
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { vrfs: true, interfaces: true, ..Default::default() }).unwrap();
    conf(&h, "vrf RED\n table 100\nexit-vrf\ninterface a0 vrf RED\n type veth peer a1\n ip address 10.0.0.1/24\n ipv6 address 2001:db8::1/64");
    conf(&h, "vrf RED\n ip route 0.0.0.0/0 10.0.0.2");
    assert!(ip("link show master RED").contains("a0"));
    eventually("addresses after joining", || {
        let a = ip("addr show a0");
        a.contains("10.0.0.1/24") && a.contains("2001:db8::1/64")
    });
    eventually("VRF default", || ip("route show table 100").lines().any(|l| l.starts_with("default ") && (l.contains("proto static") || l.contains("proto 196"))));
    assert!(ip("route show table 100").contains("unreachable default"));
    assert!(!ip("route").contains("10.0.0"));

    let red = loop {
        match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            RibEvent::Vrf(v) if v.name == "RED" => break v,
            _ => {}
        }
    };
    assert_eq!(red.table, 100);
    // Same gateway and prefix in two VRFs.
    conf(&h, "interface b0\n type veth peer b1\n ip address 10.0.0.1/24");
    add(&*c, red.id, &["10.0.0.7"], &["20.0.0.0/8"]);
    add(&*c, VrfId::DEFAULT, &["10.0.0.7"], &["20.0.0.0/8"]);
    eventually("both", || ip("route show table 100").contains("via 10.0.0.7 dev a0") && ip("route").contains("via 10.0.0.7 dev b0"));
    assert!(ip("route get 20.1.1.1 vrf RED").contains("dev a0"));

    // A VRF made by hand works as well.
    ip("link add BLUE type vrf table 200");
    ip("link set BLUE up");
    ip("route add 30.0.0.0/8 dev BLUE table 200");
    ip("link set b0 master BLUE");
    eventually("BLUE", || h.run("show vrf").unwrap().contains("table 200 (system) b0"));
    eventually("moved", || !ip("route").contains("20.0.0.0/8"));
    // Not ours: only for those who ask for it.
    let all = h.run("show ip route vrf BLUE").unwrap();
    assert!(!all.contains("30.0.0.0/8") && all.contains("Not shown: 1 "), "{all}");
    assert!(h.run("show ip route vrf BLUE kernel").unwrap().contains("K>* 30.0.0.0/8"));
    assert!(h.run("show ip route vrf BLUE 30.1.1.1").unwrap().contains("K>* 30.0.0.0/8"));
    assert!(!h.run("show ip route vrf BLUE summary").unwrap().contains("kernel"));

    // Leak: a BLUE route through RED.
    let blue = h.run("show vrf").unwrap().lines().find(|l| l.contains("BLUE")).unwrap().split(' ').nth(3).unwrap().parse().unwrap();
    let mut b = RouteBatch::new(VrfId(blue));
    let nh = NextHop { vrf: Some(red.id), ..NextHop::gateway("10.0.0.7".parse().unwrap()) };
    let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![nh], true), 200));
    b.add(p("40.0.0.0/8"), a);
    c.submit(b).unwrap();
    eventually("leak", || ip("route show table 200").contains("via 10.0.0.7 dev a0"));

    ip("link del RED");
    eventually("RED gone", || !h.run("show running-config").unwrap().contains("vrf RED") && !h.run("show vrf").unwrap().contains("RED"));
    eventually("a0 released", || ip("route").contains("10.0.0.0/24 dev a0"));
    assert!(!ip_ok("route show table 100") || !ip("route show table 100").contains("proto static") && !ip("route show table 100").contains("proto 196"));
    assert!(!h.run("show running-config").unwrap().contains("master RED"));
    assert!(rx.try_iter().any(|e| matches!(e, RibEvent::VrfGone { name, .. } if name == "RED")));
    conf(&h, "no vrf BLUE");
    assert!(!ip("link").contains("BLUE"));
}

#[test]
fn next_hops_are_resolved_and_follow_the_network() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, rx) = bgp(&h);
    c.track_nexthop(VrfId::DEFAULT, "192.0.2.1".parse().unwrap()).unwrap();
    let status = || loop {
        if let RibEvent::NextHop(s) = rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            return s;
        }
    };
    assert!(!status().reachable);
    add(&*c, VrfId::DEFAULT, &["192.0.2.1"], &["20.0.0.0/8", "21.0.0.0/8"]);
    wait();
    assert!(!ip("route").contains("20.0.0.0/8"));

    conf(&h, "ip route 192.0.2.0/24 10.0.1.2\nip route 192.0.2.0/24 10.0.2.2 250");
    assert!(status().reachable);
    eventually("via a0", || ip("route show 21.0.0.0/8").contains("via 10.0.1.2 dev a0 proto bgp metric 20"));

    // The backup takes over.
    ip("link set a0 down");
    eventually("via b0", || ip("route show 20.0.0.0/8").contains("via 10.0.2.2 dev b0"));
    ip("link set a0 up");
    eventually("back to a0", || ip("route show 20.0.0.0/8").contains("via 10.0.1.2 dev a0"));

    // ECMP through the same prefix, and in-place replacement of the group.
    let nhid = |s: &str| s.split("nhid ").nth(1).map_or(String::new(), |s| s.split(' ').next().unwrap().to_string());
    let before = nhid(&ip("route show 20.0.0.0/8"));
    conf(&h, "ip route 192.0.2.0/24 10.0.2.2 1");
    eventually("ECMP", || {
        let r = ip("route show 20.0.0.0/8");
        r.contains("via 10.0.1.2 dev a0") && r.contains("via 10.0.2.2 dev b0")
    });
    assert_eq!(nhid(&ip("route show 20.0.0.0/8")), before);

    // A route does not resolve through itself.
    add(&*c, VrfId::DEFAULT, &["192.0.2.1"], &["192.0.2.0/25"]);
    wait();
    assert!(ip("route show 20.0.0.0/8").contains("via 10.0.1.2 dev a0"));

    conf(&h, "no ip route 192.0.2.0/24");
    eventually("gone", || !ip("route").contains("proto bgp"));
    assert!(!rx.try_iter().filter_map(|e| if let RibEvent::NextHop(s) = e { Some(s) } else { None }).last().unwrap().reachable);
    drop(c);
    eventually("all withdrawn", || h.run("show ip route bgp").unwrap().is_empty());
}

#[test]
fn routes_of_others() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { redistribute: vec![Proto::Kernel, Proto::Connected], ..Default::default() }).unwrap();
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    let route = |x: &str| ip(&format!("route show {x}"));
    eventually("installed", || route("20.0.0.0/8").contains("bgp") && route("30.0.0.0/8").contains("bgp"));

    // Ours come back.
    ip("route del 20.0.0.0/8");
    eventually("reasserted", || route("20.0.0.0/8").contains("bgp"));
    ip("route del 30.0.0.0/8");
    ip("route replace 20.0.0.0/8 via 10.0.2.9 metric 20 proto static");
    eventually("reasserted", || route("20.0.0.0/8").contains("bgp") && route("30.0.0.0/8").contains("bgp"));
    let all = if have_objects() { ip("nexthop") } else { String::new() };
    for x in all.lines().filter(|l| l.contains("group")) {
        ip(&format!("nexthop del id {}", x.split(' ').nth(1).unwrap()));
    }
    eventually("objects are back", || route("20.0.0.0/8").contains("bgp") && route("30.0.0.0/8").contains("bgp"));

    // The administrator's take precedence, and vanish silently with the link.
    ip("route add 20.0.0.0/8 via 10.0.2.9");
    eventually("kernel route wins", || !route("20.0.0.0/8").contains("bgp"));
    assert!(h.run("show ip route 20.0.0.0/8").unwrap().contains("K>* 20.0.0.0/8 [0/0] via 10.0.2.9, b0"));
    ip("link set b0 down");
    eventually("BGP again", || route("20.0.0.0/8").contains("bgp"));
    ip("link set b0 up");
    wait();
    assert_eq!(h.run("show ip route kernel").unwrap(), "");
    let ev: Vec<RedistributedRoute> = rx.try_iter().flat_map(|e| if let RibEvent::Redistribute { routes, .. } = e { routes } else { vec![] }).collect();
    let of = |x: &str| ev.iter().filter(|r| r.prefix == p(x)).map(|r| (r.proto, r.route.is_some())).collect::<Vec<_>>();
    assert_eq!(of("20.0.0.0/8"), [(Proto::Kernel, true), (Proto::Kernel, false)]);
    assert_eq!(of("10.0.1.0/24"), [(Proto::Connected, true)]);
}

/// Others get to know the interface of a neighboring gateway, for `match interface`.
#[test]
fn gateways_are_told_with_their_interface() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "ip route 20.0.0.0/8 10.0.1.2\nip route 30.0.0.0/8 20.0.0.1\nip route 40.0.0.0/8 10.0.1.2 a0");
    let index = |n: &str| ip(&format!("link show dev {n}")).split(':').next().unwrap().parse::<u32>().unwrap();
    let (a, b) = (index("a0"), index("b0"));
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { redistribute: vec![Proto::Static], ..Default::default() }).unwrap();
    let mut have = std::collections::BTreeMap::new();
    let mut on = |x: &str| {
        for e in rx.try_iter() {
            if let RibEvent::Redistribute { routes, .. } = e {
                have.extend(routes.into_iter().map(|r| (r.prefix, r.route)));
            }
        }
        have.get(&p(x)).cloned().flatten().map(|r| r.group.nexthops()[0].ifindex)
    };
    eventually("told", || (on("20.0.0.0/8"), on("40.0.0.0/8")) == (Some(a), Some(a)));
    assert_eq!(on("30.0.0.0/8"), Some(0));

    // The network with the gateway moves, all at once.
    conf(&h, "interface b0\nip address 10.0.1.129/25");
    eventually("moved", || on("20.0.0.0/8") == Some(a));
    conf(&h, "interface b0\nip address 10.0.1.3/29");
    eventually("moved", || on("20.0.0.0/8") == Some(b));
    assert_eq!(on("40.0.0.0/8"), Some(a));
    conf(&h, "interface b0\nno ip address 10.0.1.3/29");
    eventually("moved back", || on("20.0.0.0/8") == Some(a));
}

#[test]
fn kernel_verdicts_are_reported() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { fib_results: true, ..Default::default() }).unwrap();
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    let e = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(e, RibEvent::FibResult { vrf: VrfId::DEFAULT, installed: vec![p("20.0.0.0/8")], failed: vec![] });
}

#[test]
fn graceful_restart() {
    if !isolate() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("zebra-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let opt = Options { config: Some(dir.join("zebra.conf")), retain: true, ..Default::default() };
    let z = Zebra::start(opt.clone()).unwrap();
    conf(&z.handle(), TWO_LINKS);
    let (c, _rx) = bgp(&z.handle());
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    let route = |x: &str| ip(&format!("route show {x}"));
    eventually("installed", || route("30.0.0.0/8").contains("bgp"));
    z.handle().run("write").unwrap();
    let conf_before = z.handle().run("show running-config").unwrap();
    // The client outlives the service, so that nothing is withdrawn.
    drop(z);
    eventually("the end is known", || c.flush(None).is_err());
    assert!(route("20.0.0.0/8").contains("bgp"));

    let z = Zebra::start(Options { graceful: Duration::from_secs(4), ..opt }).unwrap();
    assert_eq!(z.handle().run("show running-config").unwrap(), conf_before);
    // Which run a route is from shows in the number of its next hops.
    let nhid = |x: &str, n: &str| !have_objects() || route(x).contains(&format!("nhid {n}"));
    assert!(nhid("20.0.0.0/8", "15") && route("20.0.0.0/8").contains("via 10.0.1.2 dev a0"));
    let (c, _rx) = bgp(&z.handle());
    add(&*c, VrfId::DEFAULT, &["10.0.2.2"], &["20.0.0.0/8"]);
    eventually("replaced", || nhid("20.0.0.0/8", "25") && route("20.0.0.0/8").contains("via 10.0.2.2 dev b0"));
    assert!(nhid("30.0.0.0/8", "15") && route("30.0.0.0/8").contains("via 10.0.1.2 dev a0"));
    eventually("stale route swept", || route("30.0.0.0/8").is_empty());
    assert!(nhid("20.0.0.0/8", "25") && route("20.0.0.0/8").contains("via 10.0.2.2 dev b0"));
    drop(z);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Its number in the kernel is not next to those of the others.
#[test]
fn routes_of_babel_are_ours() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let c = connect(&h, Proto::Babel, Box::new(|_| {}));
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    eventually("installed", || ip("route show 20.0.0.0/8").contains("babel"));
    h.run("resync").unwrap();
    wait();
    let t = h.run("show ip route").unwrap();
    assert!(t.contains("A>* 20.0.0.0/8"), "{t}");
}

/// The rest of a previous run goes as soon as those it is from are back.
#[test]
fn restart_ends_with_the_last_protocol() {
    if !isolate() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("zebra-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let opt = Options { config: Some(dir.join("zebra.conf")), retain: true, ..Default::default() };
    let long = Options { graceful: Duration::from_secs(600), ..opt.clone() };
    let ospf = |z: &Zebra| connect(&z.handle(), Proto::Ospf, Box::new(|_| {}));
    let route = |x: &str| !ip(&format!("route show {x}")).is_empty();
    let end = |z: Zebra, c: Vec<Box<dyn RibClient>>| {
        drop(z);
        eventually("the end is known", || c.iter().all(|c| c.flush(None).is_err()));
    };
    let z = Zebra::start(opt).unwrap();
    conf(&z.handle(), TWO_LINKS);
    z.handle().run("write").unwrap();
    let (b, _ev) = bgp(&z.handle());
    let o = ospf(&z);
    add(&*b, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    add(&*o, VrfId::DEFAULT, &["10.0.1.2"], &["40.0.0.0/8", "50.0.0.0/8"]);
    eventually("installed", || ["20.0.0.0/8", "30.0.0.0/8", "40.0.0.0/8", "50.0.0.0/8"].into_iter().all(route));
    end(z, vec![b, o]);

    let z = Zebra::start(long.clone()).unwrap();
    let (b, _ev) = bgp(&z.handle());
    b.will_sweep(Some(Duration::from_secs(300))).unwrap();
    add(&*b, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    b.sweep().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert!(route("30.0.0.0/8") && route("50.0.0.0/8"), "OSPF is not back");
    let o = ospf(&z);
    o.will_sweep(None).unwrap();
    add(&*o, VrfId::DEFAULT, &["10.0.1.2"], &["40.0.0.0/8"]);
    o.sweep().unwrap();
    eventually("old routes gone", || !route("30.0.0.0/8") && !route("50.0.0.0/8"));
    assert!(route("20.0.0.0/8") && route("40.0.0.0/8"));
    end(z, vec![b, o]);

    // The limit is that of the protocol, also if it changes.
    let z = Zebra::start(long).unwrap();
    let start = Instant::now();
    let (b, _ev) = bgp(&z.handle());
    b.will_sweep(Some(Duration::from_secs(300))).unwrap();
    // One that is stopped for good is not waited for.
    drop(ospf(&z));
    b.will_sweep(Some(Duration::from_secs(4))).unwrap();
    eventually("time is up", || !route("20.0.0.0/8"));
    assert!(start.elapsed() >= Duration::from_millis(3900));
    drop(z);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn interfaces_of_all_kinds() {
    if !isolate() || !have_vrf() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "vrf RED\n table auto\ninterface d0\n type dummy\n mac-address 02:00:00:00:00:01\ninterface bond0\n type bond 802.3ad\ninterface d1\n type dummy\n shutdown\n master bond0");
    conf(&h, "interface br0 vrf RED\n type bridge\n ip address 10.5.0.1/24\ninterface d0.7\n type vlan 7 parent d0\n master br0\ninterface vx9\n type vxlan 9 local 10.0.0.1\n master br0\ninterface mv0\n type macvlan parent d0\n ip address 10.6.0.1/32");
    let all = ip("-d link");
    for x in ["vrf table 1001", "802.3ad", "vlan protocol 802.1Q id 7", "vxlan id 9 ", " local 10.0.0.1 ", "macvlan mode bridge", "02:00:00:00:00:01"] {
        assert!(all.contains(x), "{x}: {all}");
    }
    let members = ip("link show master br0");
    assert!(members.contains("d0.7@d0") && members.contains("vx9"), "{members}");
    assert!(ip("link show master bond0").contains("d1"));
    assert!(ip("route show table 1001").contains("10.5.0.0/24 dev br0"));
    assert!(h.run("show ip route").unwrap().contains("10.6.0.1/32"));

    // A child goes and comes back with its parent.
    ip("link del d0");
    eventually("recreated", || {
        let l = ip("link");
        !l.contains("d0.7@") && !l.contains("mv0@")
    });
    eventually("no longer configured", || !h.run("show running-config").unwrap().contains("interface d0\n"));
    wait();
    // They have not been shut down, although the kernel does that on the way.
    let c = h.run("show running-config").unwrap();
    assert!(c.contains("interface d0.7\n type vlan 7 parent d0\n master br0\n no shutdown") && c.contains("interface mv0"), "{c}");
    ip("link add d0 type dummy");
    eventually("children", || ip("link show master br0").contains("d0.7@d0") && ip("addr").contains("10.6.0.1/32"));
}

/// More changes than the event queue holds.
#[test]
fn recovers_from_lost_events() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, _rx) = bgp(&h);
    let mut b = RouteBatch::new(VrfId::DEFAULT);
    let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway("10.0.1.2".parse().unwrap()), 20));
    (0..1000).for_each(|i| b.add(Prefix::v4((50 << 24) | i << 8, 24), a));
    c.submit(b).unwrap();
    eventually("installed", || ip("route show proto bgp").lines().count() == 1000);
    // Tampering that is not announced looks the same as an announcement lost:
    // routes of ours that we do not know, and foreign ones.
    ip("route add 60.0.0.0/8 via 10.0.1.2 proto 186 metric 20");
    for i in 0..200 {
        ip(&format!("route del 50.0.{i}.0/24"));
    }
    conf(&h, "resync");
    eventually("repaired", || ip("route show proto bgp").lines().count() == 1000 && ip("route show 60.0.0.0/8").is_empty());
}

/// Random routes, link flaps and vandalism; then kernel and RIB must agree with
/// what was asked for.
#[test]
fn converges_after_chaos() {
    if !isolate() {
        return;
    }
    let v6 = std::path::Path::new("/proc/sys/net/ipv6").exists();
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    if v6 {
        conf(&h, "interface a0\n ipv6 address 2001:db8:1::1/64\ninterface b0\n ipv6 address 2001:db8:2::1/64");
    }
    conf(&h, "ip route 192.0.2.0/24 10.0.1.2\nip route 192.0.2.0/24 10.0.2.2 9");
    let (c, _rx) = bgp(&h);
    let mut seed = std::env::var("ZEBRA_TEST_SEED").map_or(12345u64, |s| s.parse().unwrap());
    let mut rnd = |n: u64| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let gw4 = ["10.0.1.2", "10.0.2.2", "192.0.2.1", "192.0.2.2", "203.0.113.1"];
    let gw6 = ["2001:db8:1::2", "2001:db8:2::2"];
    let mut want = std::collections::BTreeMap::new();
    for round in 0..150 {
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        for _ in 0..200 {
            let six = v6 && rnd(3) == 0;
            let x = if six { Prefix::v6((0x2a00 << 112) | (rnd(1000) as u128) << 80, 48) } else { Prefix::v4((40 << 24) | (rnd(2000) as u32) << 8, 24) };
            if rnd(4) == 0 {
                b.withdraw(x);
                want.remove(&x);
                continue;
            }
            let g = if six { gw6[rnd(2) as usize] } else { gw4[rnd(5) as usize] };
            let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway(g.parse().unwrap()), 20).metric(rnd(3) as u32));
            b.add(x, a);
            want.insert(x, g);
        }
        c.submit(b).unwrap();
        match (round % 10, rnd(4)) {
            (0, 0) => drop(ip("link set a0 down")),
            (0, 1) => drop(ip("link set a1 down")),
            (0, 2) => {
                // `ip route flush` cannot delete routes with next hop objects.
                for l in ip("route show proto bgp").lines().take(20) {
                    ip_ok(&format!("route del {}", l.split(' ').next().unwrap()));
                }
            }
            (3, _) => conf(&h, "resync"),
            (0, _) => conf(&h, "no ip route 192.0.2.0/24 10.0.1.2"),
            (5, _) => {
                ip("link set a0 up");
                ip("link set a1 up");
                conf(&h, "ip route 192.0.2.0/24 10.0.1.2");
            }
            _ => {}
        }
    }
    let expect: Vec<String> = want.iter().filter(|(_, g)| **g != "203.0.113.1").map(|(x, g)| {
        format!("{x} via {} dev {}", if g.starts_with("192") { "10.0.1.2" } else { g }, if g.contains(".2.2") && !g.starts_with("192") || g.contains(":2::") { "b0" } else { "a0" })
    }).collect();
    let mut got = vec![];
    let mut kernel = || {
        got = ["route show proto bgp", "-6 route show proto bgp"].iter().filter(|a| v6 || !a.starts_with('-')).flat_map(|a| {
            // Next hops can be on lines of their own.
            ip(a).replace("\n\t", " ").lines().map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                // Without a gateway while its group is being replaced.
                let at = w.iter().position(|w| *w == "via").unwrap_or(w.len());
                (p(w[0]), format!("{} {}", w[0], w[at..].iter().take(4).copied().collect::<Vec<_>>().join(" ")))
            }).collect::<Vec<_>>()
        }).collect::<Vec<_>>();
        got.sort();
        got.iter().map(|g| g.1.clone()).collect::<Vec<_>>()
    };
    let end = Instant::now() + Duration::from_secs(10);
    while kernel() != expect {
        if Instant::now() > end {
            let (k, e): (std::collections::BTreeSet<_>, std::collections::BTreeSet<_>) = (kernel().into_iter().collect(), expect.into_iter().collect());
            let first = |s: &str| s.split(' ').next().unwrap_or("").to_string();
            for x in k.symmetric_difference(&e).take(3) {
                eprintln!("{x}\nwanted {:?}\nRIB: {}", want.get(&p(&first(x))), h.run(&format!("show ip route {}", first(x))).unwrap());
            }
            panic!("only in the kernel: {:?}\nmissing: {:?}", k.difference(&e).take(5).collect::<Vec<_>>(), e.difference(&k).take(5).collect::<Vec<_>>());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // One group per gateway, and nothing left behind.
    drop(c);
    eventually("clean", || !have_objects() || !ip("nexthop").contains("group") || ip("nexthop").matches("group").count() == 2);
}

/// Another network namespace, with a thread that works in it.
struct Ns {
    tx: std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>,
    tid: i32,
}

impl Ns {
    fn new() -> Ns {
        let (tx, rx) = channel::<Box<dyn FnOnce() + Send>>();
        std::thread::spawn(move || rx.into_iter().for_each(|f| f()));
        let mut ns = Ns { tx, tid: 0 };
        ns.tid = ns.run(|| {
            assert!(isolate());
            nix::unistd::gettid().as_raw()
        });
        ns
    }
    #[track_caller]
    fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = channel();
        self.tx.send(Box::new(move || drop(tx.send(f())))).unwrap();
        rx.recv().expect("failed in the other namespace")
    }
    /// Connect with a cable: `here` in this namespace, `there` in the other.
    fn cable(&self, here: &str, there: &str) {
        ip(&format!("link add {here} type veth peer name {there} netns {}", self.tid));
        ip(&format!("link set {here} up"));
        let there = there.to_string();
        self.run(move || ip(&format!("link set {there} up")));
    }
}

fn udp(bind: &str, vrf: Option<&str>) -> std::net::UdpSocket {
    // Bound to a device first, or the address may not be found.
    let v6 = bind.starts_with('[');
    let s = std::net::UdpSocket::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
    let _ = &s;
    if let Some(v) = vrf {
        use socket2::{Domain, Socket, Type};
        let s2 = Socket::new(if v6 { Domain::IPV6 } else { Domain::IPV4 }, Type::DGRAM, None).unwrap();
        s2.bind_device(Some(v.as_bytes())).unwrap_or_else(|e| panic!("bind to {v}: {e}"));
        let a: std::net::SocketAddr = bind.parse().unwrap();
        s2.bind(&a.into()).unwrap_or_else(|e| panic!("bind to {bind}: {e}"));
        return s2.into();
    }
    drop(s);
    // A program that is just being started, such as nft, holds copies of our sockets for a
    // moment, also of one that has just been closed.
    let mut s = std::net::UdpSocket::bind(bind);
    for _ in 0..100 {
        if !s.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        s = std::net::UdpSocket::bind(bind);
    }
    s.unwrap()
}

/// Send packets from here to `dst` in `to` until one arrives.
#[track_caller]
fn reaches(vrf: Option<&'static str>, src: &str, to: &Ns, to_vrf: Option<&'static str>, dst: &'static str) {
    let tx = udp(src, vrf);
    let rx = to.run(move || udp(dst, to_vrf));
    rx.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let mut b = [0; 16];
    eventually(&format!("packet from {src} to {dst}"), || {
        let _ = tx.send_to(b"hello", dst);
        rx.recv_from(&mut b).is_ok_and(|(n, _)| &b[..n] == b"hello")
    });
}

fn have_mpls() -> bool {
    can(module_api::kernel::Feature::Mpls) && have("MPLS", std::path::Path::new("/proc/sys/net/mpls").exists())
}

fn label(l: u32) -> Encap {
    Encap::Mpls(Labels::new(&[l]).unwrap())
}

fn run_there(ns: &Ns, conf_text: &'static str) -> (Zebra, Handle) {
    ns.run(move || {
        let r = start();
        conf(&r.1, conf_text);
        r
    })
}

/// Two provider edge routers with one between them, as in an MPLS L3VPN.
#[test]
fn mpls_vpn() {
    if !isolate() || !have_vrf() || !have_mpls() {
        return;
    }
    let (core, far) = (Ns::new(), Ns::new());
    core.cable("a0", "c0");
    let tid = far.tid;
    core.run(move || {
        ip(&format!("link add c1 type veth peer name b0 netns {tid}"));
        ip("link set c1 up");
    });
    far.run(|| ip("link set b0 up"));

    let (_z, h) = start();
    conf(&h, "vrf RED\n table 10\ninterface r0\n type dummy\n ip address 192.168.1.1/24\n master RED\ninterface a0\n ip address 10.0.1.1/24\n mpls enable");
    let (_c, hc) = run_there(&core, "ip forwarding\ninterface c0\n ip address 10.0.1.2/24\n mpls enable\ninterface c1\n ip address 10.0.2.2/24\n mpls enable\n\
        mpls lsp 1000 10.0.2.1 implicit-null\nmpls lsp 2000 10.0.1.1 implicit-null");
    let (_f, hf) = run_there(&far, "vrf RED\n table 10\ninterface r0\n type dummy\n ip address 192.168.2.1/24\n master RED\ninterface b0\n ip address 10.0.2.1/24\n mpls enable\n\
        ip route 10.0.1.1/32 10.0.2.2 label 2000");
    eventually("static label", || core.run(|| ip("-f mpls route")).contains("1000 via inet 10.0.2.1 dev c1"));
    // Nobody has asked for a label here yet, but explicit null may come in.
    assert_ne!(std::fs::read_to_string("/proc/sys/net/mpls/platform_labels").unwrap(), "0\n");

    // The way to the other edge comes from an IGP, its label from LDP.
    let (vrf, vrf_far) = (VrfId(net_index("RED")), VrfId(far.run(|| net_index("RED"))));
    let (ospf, _r1) = client(&h, Proto::Ospf);
    let (ldp, _r2) = client(&h, Proto::Ldp);
    let (c, ev) = bgp(&h);
    c.track_nexthop(VrfId::DEFAULT, "10.0.2.1".parse().unwrap()).unwrap();
    add(&*ospf, VrfId::DEFAULT, &["10.0.1.2"], &["10.0.2.1/32"]);
    ldp.set_fec(p("10.0.2.1/32"), vec![FecLabel { gateway: "10.0.1.2".parse().unwrap(), ifindex: 0, label: 1000 }]).unwrap();
    event(&ev, "labeled next hop", |e| matches!(e, RibEvent::NextHop(s) if s.reachable && s.labels.as_slice() == [1000]));

    let vpn = |c: &dyn RibClient, vrf, gw: &str, l, prefix: &str| {
        let mut b = RouteBatch::new(vrf);
        let n = NextHop { vrf: Some(VrfId::DEFAULT), ..NextHop::gateway(gw.parse().unwrap()).with_encap(label(l)) };
        let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![n], true), 200));
        b.add(p(prefix), a);
        c.submit(b).unwrap();
    };
    vpn(&*c, vrf, "10.0.2.1", 50, "192.168.2.0/24");
    let (cf, evf) = bgp(&hf);
    vpn(&*cf, vrf_far, "10.0.1.1", 60, "192.168.1.0/24");
    c.set_label(60, Some(LabelAction::PopToVrf(vrf))).unwrap();
    cf.allocate_labels(10).unwrap();
    let e = event(&evf, "labels", |e| matches!(e, RibEvent::Labels { size: 10, .. }));
    let RibEvent::Labels { start, .. } = e else { unreachable!() };
    assert!(start >= 16);
    cf.set_label(50, Some(LabelAction::PopToVrf(vrf_far))).unwrap();
    eventually("label stack", || h.run("show ip route vrf RED").unwrap().contains("via 10.0.1.2, a0, label 1000/50"));
    eventually("kernel label", || far.run(|| ip("-f mpls route")).contains("50 dev RED"));
    reaches(Some("RED"), "192.168.1.1:0", &far, Some("RED"), "192.168.2.1:5000");

    // Without the label from LDP the outer one goes; the core cannot forward that.
    ldp.set_fec(p("10.0.2.1/32"), vec![]).unwrap();
    eventually("outer label gone", || h.run("show ip route vrf RED").unwrap().contains("via 10.0.1.2, a0, label 50"));

    // Another way to the neighbor of a static label would lead to somebody else.
    core.run(|| ip("route add 10.0.0.0/8 via 10.0.1.1"));
    core.run(|| ip("link set c1 down"));
    eventually("no link, no label", || !core.run(|| ip("-f mpls route")).contains("1000"));
    core.run(|| ip("link set c1 up"));
    eventually("label again", || core.run(|| ip("-f mpls route")).contains("1000 via inet 10.0.2.1 dev c1"));

    // Everything goes with the client.
    drop(cf);
    eventually("label removed", || !far.run(|| ip("-f mpls route")).contains("50 dev RED"));
    assert!(hf.run("show label-table").unwrap().lines().count() == 1);
    assert!(hc.run("no mpls lsp 1000").is_ok());
    eventually("static label removed", || !core.run(|| ip("-f mpls route")).contains("1000"));
    let c = hc.run("show running-config").unwrap();
    assert!(c.contains("mpls lsp 2000 10.0.1.1 implicit-null") && c.contains(" mpls enable"), "{c}");

    // Left over from a crash.
    core.run(|| std::fs::write("/proc/sys/net/mpls/platform_labels", "10000").unwrap());
    core.run(|| ip("-f mpls route add 3000 via inet 10.0.1.1 dev c0 proto 186"));
    drop((_c, hc));
    let (_c, _) = core.run(self::start);
    eventually("old labels removed", || core.run(|| ip("-f mpls route")).is_empty());
}

fn net_index(name: &str) -> u32 {
    nix::net::if_::if_nametoindex(name).unwrap_or(0)
}

fn client(h: &Handle, proto: Proto) -> (Box<dyn RibClient>, Receiver<RibEvent>) {
    let (tx, rx) = channel();
    (connect(h, proto, Box::new(move |e| drop(tx.send(e)))), rx)
}

/// Wait for a certain event.
#[track_caller]
fn event(rx: &Receiver<RibEvent>, what: &str, f: impl Fn(&RibEvent) -> bool) -> RibEvent {
    let end = Instant::now() + Duration::from_secs(10);
    let mut seen = vec![];
    while let Ok(e) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
        if f(&e) {
            return e;
        }
        seen.push(e);
    }
    panic!("no event: {what}; seen: {seen:#?}");
}

/// A segment routing policy steers colored routes, and labels change path with
/// their next hops.
#[test]
fn policies_and_backup() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (a0, b0) = (net_index("a0"), net_index("b0"));
    let gw = |a: &str, i| NextHop { ifindex: i, ..NextHop::gateway(a.parse().unwrap()) };
    let (te, r) = client(&h, Proto::SrTe);
    let (c, ev) = bgp(&h);
    let end: std::net::IpAddr = "9.9.9.9".parse().unwrap();
    add(&*te, VrfId::DEFAULT, &["10.0.1.2"], &["9.9.9.9/32"]);
    let mut b = RouteBatch::new(VrfId::DEFAULT);
    let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![NextHop { color: 7, ..NextHop::gateway(end) }], true), 20));
    b.add(p("20.0.0.0/8"), a);
    c.submit(b).unwrap();
    c.track_colored(VrfId::DEFAULT, end, 7).unwrap();
    let via = |what: &'static str| eventually(what, || ip("route show 20.0.0.0/8").contains(what));
    via("via 10.0.1.2 dev a0");
    // Again is what a process does that has restarted. It has to hear about it too.
    for what in ["usable", "again"] {
        te.set_policy(7, end, Some(NextHopGroup::new(vec![gw("10.0.2.2", b0)], false))).unwrap();
        event(&r, what, |e| *e == RibEvent::Policy { color: 7, endpoint: end, up: true });
        via("via 10.0.2.2 dev b0");
    }
    event(&ev, "policy", |e| matches!(e, RibEvent::NextHop(s) if s.color == 7 && s.ifindexes == [b0]));
    te.set_policy(7, end, None).unwrap();
    via("via 10.0.1.2 dev a0");
    // A policy makes an address reachable that has no route.
    let far: std::net::IpAddr = "9.9.9.8".parse().unwrap();
    c.track_colored(VrfId::DEFAULT, far, 7).unwrap();
    event(&ev, "no route", |e| matches!(e, RibEvent::NextHop(s) if s.addr == far && s.color == 7 && !s.reachable));
    te.set_policy(7, far, Some(NextHopGroup::new(vec![gw("10.0.2.2", b0)], false))).unwrap();
    event(&ev, "reachable", |e| matches!(e, RibEvent::NextHop(s) if s.addr == far && s.color == 7 && s.reachable && !s.connected));
    te.set_policy(7, far, None).unwrap();
    event(&ev, "gone", |e| matches!(e, RibEvent::NextHop(s) if s.addr == far && s.color == 7 && !s.reachable));

    // Fast reroute.
    let backup = NextHop { backup: true, ..gw("10.0.2.2", b0) };
    let mut b = RouteBatch::new(VrfId::DEFAULT);
    let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![gw("10.0.1.2", a0), backup], false), 110));
    b.add(p("20.0.0.0/8"), a);
    c.submit(b).unwrap();
    assert!(!ip("route show 20.0.0.0/8").contains("b0"));
    ip("link set a1 down");
    via("via 10.0.2.2 dev b0");
    ip("link set a1 up");
    via("via 10.0.1.2 dev a0");
}

/// A policy given by segments goes where our own label table sends the first of them.
#[test]
fn policy_by_labels() {
    if !isolate() || !have_mpls() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "interface a0\n mpls enable\ninterface b0\n mpls enable");
    let end: std::net::IpAddr = "9.9.9.9".parse().unwrap();
    let to = |a: &str, out: &[u32]| {
        let n = NextHop::gateway(a.parse().unwrap());
        LabelAction::Forward(NextHopGroup::new(vec![n.with_encap(Encap::Mpls(Labels::new(out).unwrap()))], false))
    };
    let (igp, _r) = client(&h, Proto::Isis);
    let (te, ev) = client(&h, Proto::SrTe);
    let (c, _e) = bgp(&h);
    let path = |l: &[u32]| NextHopGroup::new(vec![NextHop::labels(Labels::new(l).unwrap())], false);
    let state = |what: &str, want: bool| event(&ev, what, |e| *e == RibEvent::Policy { color: 7, endpoint: end, up: want });
    te.set_policy(7, end, Some(path(&[16050, 16060]))).unwrap();
    te.set_label(1111, Some(LabelAction::Forward(path(&[16050, 16060])))).unwrap();
    state("not usable yet", false);
    let mut b = RouteBatch::new(VrfId::DEFAULT);
    let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![NextHop { color: 7, ..NextHop::gateway(end) }], true), 20));
    b.add(p("20.0.0.0/8"), a);
    c.submit(b).unwrap();
    igp.set_label(16050, Some(to("10.0.1.2", &[17050]))).unwrap();
    state("usable", true);
    let route = |what: &'static str| eventually(what, || ip("route show 20.0.0.0/8").replace("  ", " ").contains(what));
    let label = |what: &'static str| eventually(what, || ip("-f mpls route show").lines().any(|l| l.starts_with("1111 ") && l.contains(what)));
    route("encap mpls 17050/16060 via 10.0.1.2 dev a0");
    label("as to 17050/16060 via inet 10.0.1.2 dev a0");
    // Another way, where the neighbor is the one that the first label means.
    igp.set_label(16050, Some(to("10.0.2.2", &[Labels::IMPLICIT_NULL]))).unwrap();
    route("encap mpls 16060 via 10.0.2.2 dev b0");
    label("as to 16060 via inet 10.0.2.2 dev b0");
    // Another path, which leads to itself.
    te.set_policy(7, end, Some(path(&[1111]))).unwrap();
    state("through the binding label", true);
    te.set_label(1111, Some(LabelAction::Forward(path(&[1111])))).unwrap();
    state("a circle", false);
    te.set_policy(7, end, Some(path(&[16050]))).unwrap();
    state("one segment", true);
    igp.set_label(16050, None).unwrap();
    state("the segment is gone", false);
    eventually("no route", || !ip("route").contains("20.0.0.0/8"));
}

/// A protocol that restarts keeps its routes, without the kernel noticing.
#[test]
fn routes_survive_a_protocol_restart() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, _r) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    eventually("routes", || ip("route").matches("via 10.0.1.2").count() == 2);
    let before = ip("-d route show 20.0.0.0/8");
    c.hold_routes(Duration::from_secs(4)).unwrap();
    drop(c);
    wait();
    assert_eq!(ip("route").matches("via 10.0.1.2").count(), 2);
    let (c, r) = bgp(&h);
    c.subscribe(Subscription { fib_results: true, ..Default::default() }).unwrap();
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    // Although nothing has to be written.
    let there = |e: &RibEvent| *e == RibEvent::FibResult { vrf: VrfId::DEFAULT, installed: vec![p("20.0.0.0/8")], failed: vec![] };
    eventually("it is installed", || r.try_iter().any(|e| there(&e)));
    wait();
    assert!(ip("route").contains("30.0.0.0/8"));
    eventually("old route swept", || !ip("route").contains("30.0.0.0/8"));
    assert_eq!(ip("-d route show 20.0.0.0/8"), before);

    // Nobody comes back.
    c.hold_routes(Duration::from_millis(300)).unwrap();
    drop(c);
    eventually("all withdrawn", || !ip("route").contains("20.0.0.0/8"));

    // Told that it is complete.
    let (c, _r) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    c.hold_routes(Duration::from_secs(60)).unwrap();
    drop(c);
    let (c, _r) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["30.0.0.0/8"]);
    c.sweep().unwrap();
    // Neither may be there yet.
    eventually("swept", || {
        let r = ip("route");
        r.contains("30.0.0.0/8") && !r.contains("20.0.0.0/8")
    });
}

/// During an upgrade there are two clients of one protocol for a moment.
#[test]
fn a_successor_goes_on() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (old, r) = bgp(&h);
    old.allocate_labels(10).unwrap();
    add(&*old, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    eventually("routes", || ip("route").matches("via 10.0.1.2").count() == 2);
    let first = r.iter().find_map(|e| if let RibEvent::Labels { start, .. } = e { Some(start) } else { None }).unwrap();
    let before = ip("-d route show 20.0.0.0/8");

    let (new, r) = bgp(&h);
    new.subscribe(Subscription { interfaces: true, ..Default::default() }).unwrap();
    new.sync(5).unwrap();
    let seen: Vec<RibEvent> = r.iter().take_while(|e| *e != RibEvent::Synced(5)).collect();
    assert_eq!(seen.iter().filter(|e| matches!(e, RibEvent::Interface(i) if ["a0", "a1", "b0", "b1"].contains(&&*i.name))).count(), 4);
    // What the old one does at last cannot harm, however it ends.
    old.hold_routes(Duration::from_millis(100)).unwrap();
    drop(old);
    wait();
    assert_eq!(ip("route").matches("via 10.0.1.2").count(), 2);

    // It says what it still wants. Labels stay with the protocol.
    new.renew(Duration::from_secs(60)).unwrap();
    new.reserve_labels(first, 10).unwrap();
    add(&*new, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    wait();
    assert!(ip("route").contains("30.0.0.0/8"));
    new.sweep().unwrap();
    eventually("swept", || !ip("route").contains("30.0.0.0/8"));
    assert_eq!(ip("-d route show 20.0.0.0/8"), before);
    assert!(r.iter().any(|e| e == RibEvent::Labels { start: first, size: 10 }));

    // Another one, soon after. Nothing depends on what the first had said.
    let (last, r) = bgp(&h);
    last.sync(6).unwrap();
    event(&r, "it is there", |e| *e == RibEvent::Synced(6));
    drop(new);
    wait();
    assert_eq!(ip("-d route show 20.0.0.0/8"), before);
    drop(last);
    eventually("withdrawn", || !ip("route").contains("20.0.0.0/8"));
}

fn have_vxlan() -> bool {
    let ok = ip_ok("link add probe type bridge") && ip_ok("link add probe2 type vxlan id 1 dstport 4789");
    let _ = (ip_ok("link del probe"), ip_ok("link del probe2"));
    have("VXLAN", ok) && can(module_api::kernel::Feature::Evpn)
}

/// Stands in for BGP: tells each side about the hosts of the other.
fn relay(from: Receiver<RibEvent>, to: std::sync::Arc<Box<dyn RibClient>>, vtep: &str, log: std::sync::mpsc::Sender<RibEvent>) {
    let dest = MacDest::Vtep(vtep.parse().unwrap());
    std::thread::spawn(move || {
        for e in from {
            let _ = match &e {
                RibEvent::LocalMac(m) => to.set_remote_mac(m.vni, m.mac, m.ip, Some(RemoteMac { dest, flags: m.flags, seq: m.seq })),
                RibEvent::LocalMacGone { vni, mac, ip } => to.set_remote_mac(*vni, *mac, *ip, None),
                RibEvent::Vni(v) if !v.l3 => to.set_flood(v.vni, dest_ip(dest), v.up),
                RibEvent::VniGone { vni } => to.set_flood(*vni, dest_ip(dest), false),
                _ => Ok(()),
            };
            let _ = log.send(e);
        }
    });
}

fn dest_ip(d: MacDest) -> std::net::IpAddr {
    match d {
        MacDest::Vtep(a) => a,
        MacDest::Segment(_) => unreachable!(),
    }
}

/// Two VTEPs with a host each. Hosts reach each other, and one moves.
#[test]
fn evpn_bridging() {
    if !isolate() || !have_vxlan() {
        return;
    }
    let (b, h1, h2) = (Ns::new(), Ns::new(), Ns::new());
    b.cable("u0", "u0");
    h1.cable("p1", "eth0");
    h1.cable("p9", "eth9");
    let tid = h2.tid;
    b.run(move || {
        ip(&format!("link add p2 type veth peer name eth0 netns {tid}"));
        ip("link set p2 up");
    });
    h1.run(|| ip("addr add 10.10.0.11/24 dev eth0"));
    h2.run(|| {
        ip("link set eth0 address 02:00:00:00:00:22 up");
        ip("addr add 10.10.0.12/24 dev eth0")
    });

    let (_za, a) = start();
    conf(&a, "interface u0\n ip address 10.0.0.1/24\ninterface br10\n type bridge\n ip address 10.10.0.1/24\ninterface vx100\n type vxlan 100 local 10.0.0.1\n master br10\n\
        interface p1\n master br10\ninterface p9\n master br10");
    let (_zb, hb) = run_there(&b, "interface u0\n ip address 10.0.0.2/24\ninterface br10\n type bridge\n ip address 10.10.0.2/24\ninterface vx100\n type vxlan 100 local 10.0.0.2\n master br10\n\
        interface p2\n master br10");
    let (ca, ea) = bgp(&a);
    let (cb, eb) = bgp(&hb);
    let (ca, cb) = (std::sync::Arc::new(ca), std::sync::Arc::new(cb));
    let ((la, seen_a), (lb, seen_b)) = (channel(), channel());
    relay(ea, cb.clone(), "10.0.0.1", la);
    relay(eb, ca.clone(), "10.0.0.2", lb);
    for c in [&ca, &cb] {
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    }
    let v = event(&seen_a, "VNI", |e| matches!(e, RibEvent::Vni(v) if v.up));
    let RibEvent::Vni(v) = v else { unreachable!() };
    assert_eq!((v.vni, v.l3, v.svi, v.local_vtep), (100, false, net_index("br10"), Some("10.0.0.1".parse().unwrap())));

    // Across the tunnel, with ARP flooded.
    let mac2 = [2, 0, 0, 0, 0, 0x22];
    h1.run(|| ()); // both are ready
    let tx = h1.run(|| udp("10.10.0.11:0", None));
    let rx = h2.run(|| udp("10.10.0.12:5000", None));
    rx.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let mut buf = [0; 16];
    eventually("frame through the tunnel", || {
        tx.send_to(b"hello", "10.10.0.12:5000").unwrap();
        rx.recv_from(&mut buf).is_ok()
    });
    event(&seen_b, "host", |e| matches!(e, RibEvent::LocalMac(m) if m.mac == mac2 && m.ip.is_none() && m.seq == 0));
    eventually("remote MAC", || a.run("show evpn mac vni 100").unwrap().contains("02:00:00:00:00:22  remote  10.0.0.2"));
    let fdb = || String::from_utf8(Command::new("bridge").args(["fdb", "show", "dev", "vx100"]).output().unwrap().stdout).unwrap();
    eventually("kernel entry", || fdb().contains("02:00:00:00:00:22 dst 10.0.0.2 self extern_learn"));
    assert!(fdb().contains("00:00:00:00:00:00 dst 10.0.0.2 self permanent"), "{}", fdb());
    // Learning is left to us on the tunnel.
    assert!(ip("-d link show vx100").contains("nolearning"));

    // The switch talks to its host, and so learns its IP address.
    let sw = b.run(|| udp("10.10.0.2:0", None));
    eventually("neighbor", || {
        sw.send_to(b"hello", "10.10.0.12:5000").unwrap();
        ip("neigh show dev br10").contains("10.10.0.12 lladdr 02:00:00:00:00:22 extern_learn")
    });

    let host = a.run("show evpn mac vni 100 mac 02:00:00:00:00:22").unwrap();
    assert!(host.contains(" Remote VTEP: 10.0.0.2\n") && host.contains(" Uptime: 00:0") && host.contains("    10.10.0.12 Active\n"), "{host}");
    let vni: serde_json::Value = serde_json::from_str(&a.run("show evpn vni 100 json").unwrap()).unwrap();
    assert_eq!((&vni["bridge"], &vni["vtepIp"], &vni["remoteVteps"][0]["ip"]), (&"br10".into(), &"10.0.0.1".into(), &"10.0.0.2".into()), "{vni}");

    // The host moves over here.
    h2.run(|| ip("link set eth0 address 02:00:00:00:00:99"));
    h1.run(|| {
        ip("link set eth9 address 02:00:00:00:00:22");
        ip("addr add 10.10.0.12/24 dev eth9")
    });
    let moved = h1.run(|| udp("10.10.0.12:0", Some("eth9")));
    eventually("move", || {
        moved.send_to(b"hello", "10.10.0.1:9").unwrap();
        a.run("show evpn mac vni 100").unwrap().contains("02:00:00:00:00:22  local   p9")
    });
    event(&seen_a, "moved host", |e| matches!(e, RibEvent::LocalMac(m) if m.mac == mac2 && m.ip.is_none() && m.seq == 1));
    event(&seen_a, "moved address", |e| matches!(e, RibEvent::LocalMac(m) if m.mac == mac2 && m.ip.is_some() && m.seq == 1));
    eventually("other side follows", || hb.run("show evpn mac vni 100").unwrap().contains("02:00:00:00:00:22  remote  10.0.0.1"));
    eventually("local entry gone", || !fdb().contains("02:00:00:00:00:22"));
    eventually("neighbor on the other side", || b.run(|| ip("neigh show dev br10")).contains("10.10.0.12 lladdr 02:00:00:00:00:22 extern_learn"));

    // Deleted by other hands; and lost with the link.
    let there = |b: &Ns| b.run(|| String::from_utf8(Command::new("bridge").args(["fdb", "show", "dev", "vx100"]).output().unwrap().stdout).unwrap());
    eventually("entry there", || there(&b).contains("02:00:00:00:00:22 dst 10.0.0.1 self extern_learn"));
    b.run(|| Command::new("bridge").args(["fdb", "del", "02:00:00:00:00:22", "dev", "vx100", "self"]).status().unwrap());
    eventually("entry back", || there(&b).contains("02:00:00:00:00:22 dst 10.0.0.1 self extern_learn"));
    b.run(|| (ip("link set vx100 down"), ip("link set vx100 up")));
    eventually("entries back", || there(&b).contains("02:00:00:00:00:22 dst 10.0.0.1 self extern_learn") && there(&b).contains("00:00:00:00:00:00 dst 10.0.0.1 self permanent"));

    // The host goes away for good.
    ip("link del p9");
    event(&seen_a, "host gone", |e| matches!(e, RibEvent::LocalMacGone { mac, ip: None, .. } if *mac == mac2));
    eventually("gone everywhere", || !there(&b).contains("02:00:00:00:00:22"));

    // Nothing of ours is left at the end.
    ca.set_remote_mac(100, [2, 0, 0, 0, 0, 0x33], Some("10.10.0.33".parse().unwrap()),
        Some(RemoteMac { dest: MacDest::Vtep("10.0.0.2".parse().unwrap()), flags: MacFlags { sticky: true, ..Default::default() }, seq: 0 })).unwrap();
    eventually("sticky entry", || fdb().contains("02:00:00:00:00:33"));
    drop(_za);
    assert!(!fdb().contains("02:00:00:00:00:33") && !fdb().contains("00:00:00:00:00:00"), "{}", fdb());
    assert!(!ip("neigh").contains("10.10.0.33"));
}

/// Symmetric routing between two VTEPs through an L3 VNI.
#[test]
fn evpn_routing() {
    if !isolate() || !have_vrf() || !have_vxlan() {
        return;
    }
    let b = Ns::new();
    b.cable("u0", "u0");
    let (_za, a) = start();
    conf(&a, "ip forwarding\nvrf RED\n table 10\n vni 500\ninterface u0\n ip address 10.0.0.1/24\ninterface br500\n type bridge\n master RED\ninterface vx500\n type vxlan 500 local 10.0.0.1\n master br500\n\
        interface r0\n type dummy\n ip address 192.168.1.1/24\n master RED");
    let (_zb, hb) = run_there(&b, "ip forwarding\nvrf RED\n table 10\n vni 500\ninterface u0\n ip address 10.0.0.2/24\ninterface br500\n type bridge\n master RED\ninterface vx500\n type vxlan 500 local 10.0.0.2\n master br500\n\
        interface r0\n type dummy\n ip address 192.168.2.1/24\n ipv6 address 2001:db8:2::1/64\n master RED");
    let up = |ev: &Receiver<RibEvent>| match event(ev, "L3 VNI", |e| matches!(e, RibEvent::Vni(v) if v.up && v.l3 && v.vrf.0 != 0)) {
        RibEvent::Vni(v) => v,
        _ => unreachable!(),
    };
    let (ca, ea) = bgp(&a);
    let (cb, eb) = bgp(&hb);
    for c in [&ca, &cb] {
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    }
    let (va, vb) = (up(&ea), up(&eb));
    let route = |c: &dyn RibClient, vrf, vtep: &str, mac: Option<Mac>, prefixes: &[&str]| {
        let mut b = RouteBatch::new(vrf);
        let n = NextHop::gateway(vtep.parse().unwrap()).with_encap(Encap::Vxlan { vni: 500, router_mac: mac.unwrap() });
        let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![n], true), 20));
        prefixes.iter().for_each(|x| b.add(p(x), a));
        c.submit(b).unwrap();
    };
    route(&*ca, va.vrf, "10.0.0.2", vb.router_mac, &["192.168.2.0/24", "2001:db8:2::/64"]);
    route(&*cb, vb.vrf, "10.0.0.1", va.router_mac, &["192.168.1.0/24"]);
    reaches(Some("RED"), "192.168.1.1:0", &b, Some("RED"), "192.168.2.1:5000");
    eventually("IPv6 route", || ip("-6 route show vrf RED").contains("via ::ffff:10.0.0.2 dev br500"));

    // The VTEP is unreachable: so are the networks behind it.
    ip("link set u0 down");
    eventually("withdrawn", || !ip("route show vrf RED").contains("192.168.2.0"));
    ip("link set u0 up");
    reaches(Some("RED"), "192.168.1.1:0", &b, Some("RED"), "192.168.2.1:5001");
    ca.flush(None).unwrap();
    eventually("router MAC removed", || !ip("neigh show dev br500").contains("10.0.0.2"));
}

/// A bridge and one tunnel device for many networks, given as VLAN and VNI.
fn shared_tunnel(vtep: &str, nets: &[(u16, u32)]) {
    let bridge = |args: String| assert!(Command::new("bridge").args(args.split(' ')).status().unwrap().success(), "{args}");
    ip("link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0");
    ip(&format!("link add vx0 type vxlan external local {vtep} dstport 4789 nolearning"));
    ip("link set vx0 master br0");
    bridge("link set dev vx0 vlan_tunnel on learning off neigh_suppress on".into());
    for (vlan, vni) in nets {
        bridge(format!("vlan add dev vx0 vid {vlan}"));
        bridge(format!("vlan add dev vx0 vid {vlan} tunnel_info id {vni}"));
    }
    ip("link set br0 up");
    ip("link set vx0 up");
}

#[test]
fn evpn_with_one_tunnel_device() {
    if !isolate() || !have_vxlan() || !have("VLANs in bridges", ip_ok("link add probe type bridge vlan_filtering 1") && ip_ok("link del probe")) {
        return;
    }
    // Two hosts with the same MAC addresses, in different networks.
    let (b, h1, h2) = (Ns::new(), Ns::new(), Ns::new());
    b.cable("u0", "u0");
    let nets = [(10, 1010), (20, 1021), (21, 1022)];
    let access = |p: &str, vlan: u16| {
        ip(&format!("link set {p} up master br0"));
        assert!(Command::new("bridge").args(["vlan", "add", "dev", p, "vid", &vlan.to_string(), "pvid", "untagged"]).status().unwrap().success());
    };
    shared_tunnel("10.0.0.1", &nets);
    b.run(move || shared_tunnel("10.0.0.2", &nets));
    let tid = h2.tid;
    for n in [1u16, 2] {
        h1.cable(&format!("p{n}"), &format!("eth{n}"));
        access(&format!("p{n}"), n * 10);
        b.run(move || {
            ip(&format!("link add p{n} type veth peer name eth{n} netns {tid}"));
            access(&format!("p{n}"), n * 10);
        });
        h1.run(move || ip(&format!("addr add 10.10.{n}.11/24 dev eth{n}")));
        h2.run(move || {
            ip(&format!("link set eth{n} address 02:00:00:00:00:22 up"));
            ip(&format!("addr add 10.10.{n}.12/24 dev eth{n}"))
        });
    }
    let (za, a) = start();
    conf(&a, "interface u0\n ip address 10.0.0.1/24");
    let (_zb, hb) = run_there(&b, "interface u0\n ip address 10.0.0.2/24");
    let (ca, ea) = bgp(&a);
    let (cb, eb) = bgp(&hb);
    let (ca, cb) = (std::sync::Arc::new(ca), std::sync::Arc::new(cb));
    let ((la, seen_a), (lb, _seen_b)) = (channel(), channel());
    relay(ea, cb.clone(), "10.0.0.1", la);
    relay(eb, ca.clone(), "10.0.0.2", lb);
    for c in [&ca, &cb] {
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    }
    for (_, n) in nets {
        event(&seen_a, "VNI", |e| matches!(e, RibEvent::Vni(v) if v.up && v.vni == n && v.local_vtep == Some("10.0.0.1".parse().unwrap())));
    }
    for n in [1u16, 2] {
        let tx = h1.run(move || udp(&format!("10.10.{n}.11:0"), None));
        let rx = h2.run(move || udp(&format!("10.10.{n}.12:5000"), None));
        rx.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        eventually("frame through the tunnel", || {
            tx.send_to(b"hello", format!("10.10.{n}.12:5000")).unwrap();
            rx.recv_from(&mut [0; 16]).is_ok()
        });
    }
    let fdb = || String::from_utf8(Command::new("bridge").args(["fdb", "show", "dev", "vx0"]).output().unwrap().stdout).unwrap();
    for (vlan, vni) in &nets[..2] {
        eventually("in the device", || fdb().contains(&format!("02:00:00:00:00:22 dst 10.0.0.2 src_vni {vni} self extern_learn")));
        eventually("in the bridge", || fdb().contains(&format!("02:00:00:00:00:22 vlan {vlan} extern_learn master br0")));
        assert!(fdb().contains(&format!("00:00:00:00:00:00 dst 10.0.0.2 src_vni {vni} self permanent")), "{}", fdb());
    }
    // One of them goes away.
    h2.run(|| ip("link del eth2"));
    // The whole address: that of the tunnel device, which is a random one, can end in the same way.
    let has = |what: &str| fdb().contains(&format!("02:00:00:00:00:22 {what}"));
    eventually("gone in one network", || !has("dst 10.0.0.2 src_vni 1021") && !has("vlan 20"));
    assert!(has("dst 10.0.0.2 src_vni 1010") && has("vlan 10"));
    // Deleted by other hands.
    Command::new("bridge").args(["fdb", "del", "02:00:00:00:00:22", "dev", "vx0", "src_vni", "1010", "self"]).status().unwrap();
    eventually("entry back", || has("dst 10.0.0.2 src_vni 1010"));
    // A network is taken off the device.
    Command::new("bridge").args(["vlan", "del", "dev", "vx0", "vid", "21", "tunnel_info", "id", "1022"]).status().unwrap();
    event(&seen_a, "VNI gone", |e| matches!(e, RibEvent::VniGone { vni: 1022 }));
    // Told before the kernel has done it.
    eventually("no flooding there", || !fdb().contains("src_vni 1022"));
    drop(za);
    assert!(!fdb().contains("dst 10.0.0.2"), "{}", fdb());
}

/// Each VTEP uses a VNI of its own for the same VRF.
#[test]
fn evpn_downstream_vni() {
    if !isolate() || !have_vrf() || !have_vxlan() || !have("VLANs", ip_ok("link add probe type bridge vlan_filtering 1") && ip_ok("link add link probe probe9 type vlan id 9") && ip_ok("link del probe")) {
        return;
    }
    let b = Ns::new();
    b.cable("u0", "u0");
    let l3 = |vtep: &str, vni: u32| {
        shared_tunnel(vtep, &[(50, vni)]);
        assert!(Command::new("bridge").args("vlan add dev br0 vid 50 self".split(' ')).status().unwrap().success());
        ip("link add link br0 name svi type vlan id 50");
    };
    l3("10.0.0.1", 500);
    b.run(move || l3("10.0.0.2", 600));
    let (_za, a) = start();
    conf(&a, "ip forwarding\nvrf RED\n table 10\n vni 500\ninterface u0\n ip address 10.0.0.1/24\ninterface svi\n master RED\n no shutdown\ninterface r0\n type dummy\n ip address 192.168.1.1/24\n master RED");
    let (_zb, hb) = run_there(&b, "ip forwarding\nvrf RED\n table 10\n vni 600\ninterface u0\n ip address 10.0.0.2/24\ninterface svi\n master RED\n no shutdown\n\
        interface r0\n type dummy\n ip address 192.168.2.1/24\n ipv6 address 2001:db8:2::1/64\n master RED");
    let (ca, ea) = bgp(&a);
    let (cb, eb) = bgp(&hb);
    let up = |c: &dyn RibClient, ev: &Receiver<RibEvent>| {
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
        match event(ev, "L3 VNI", |e| matches!(e, RibEvent::Vni(v) if v.up && v.l3 && v.vrf.0 != 0)) {
            RibEvent::Vni(v) => v,
            _ => unreachable!(),
        }
    };
    let (va, vb) = (up(&*ca, &ea), up(&*cb, &eb));
    let route = |c: &dyn RibClient, vrf, vtep: &str, to: &VniInfo, prefixes: &[&str]| {
        let mut b = RouteBatch::new(vrf);
        let n = NextHop::gateway(vtep.parse().unwrap()).with_encap(Encap::Vxlan { vni: to.vni, router_mac: to.router_mac.unwrap() });
        let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![n], true), 20));
        prefixes.iter().for_each(|x| b.add(p(x), a));
        c.submit(b).unwrap();
    };
    route(&*ca, va.vrf, "10.0.0.2", &vb, &["192.168.2.0/24", "2001:db8:2::/64"]);
    route(&*cb, vb.vrf, "10.0.0.1", &va, &["192.168.1.0/24"]);
    eventually("route", || ip("route show vrf RED").contains("encap ip id 600"));
    reaches(Some("RED"), "192.168.1.1:0", &b, Some("RED"), "192.168.2.1:5000");
    eventually("IPv6 route", || ip("-6 route show vrf RED").contains("encap ip id 600"));
    ca.flush(None).unwrap();
    eventually("router MAC removed", || !ip("neigh show dev vx0").contains("10.0.0.2"));
}

/// A bond shared with other routers.
#[test]
fn evpn_multihoming() {
    if !isolate() || !have_vxlan() || !can(module_api::kernel::Feature::EvpnMh) || !have("bonding", ip_ok("link add bond9 type bond")) {
        return;
    }
    ip("link del bond9");
    let (_z, h) = start();
    conf(&h, "evpn mh startup-delay 0\ninterface u0\n type veth peer u1\n ip address 10.0.0.1/24\ninterface br10\n type bridge\ninterface vx100\n type vxlan 100 local 10.0.0.1\n master br10\n\
        interface m0\n type veth peer m1\n shutdown\ninterface bond1\n type bond active-backup\n master br10\n evpn mh es-id 7\n evpn mh es-sys-mac 00:11:22:33:44:55\n evpn mh es-df-pref 100");
    conf(&h, "interface m0\n master bond1\n no shutdown");
    let (c, ev) = bgp(&h);
    c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    let esi = [3, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 7];
    event(&ev, "segment", |e| matches!(e, RibEvent::Segment(s) if s.esi == esi && s.up && s.vnis == [100] && s.df_preference == 100));
    let bond = net_index("bond1");
    let fdb = |dev: &str| String::from_utf8(Command::new("bridge").args(["-d", "fdb", "show", "dev", dev]).output().unwrap().stdout).unwrap();
    let to = |dest| Some(RemoteMac { dest, flags: MacFlags::default(), seq: 0 });
    let v = |a: &str| a.parse::<std::net::IpAddr>().unwrap();

    // A host behind a segment that is not here: balanced over its routers.
    let far = [3, 9, 9, 9, 9, 9, 9, 0, 0, 1];
    // Older kernels cannot do that, and get one of the endpoints. Whether routes have next hop
    // objects makes no difference for bridges.
    let groups = can_objects() && ip_ok("nexthop add id 777 via 10.0.0.9 fdb") && ip_ok("nexthop del id 777");
    let endpoints = |n: usize| !groups || ip("nexthop").matches("scope link proto zebra fdb").count() == n;
    let to_far = |n: u32, first: &str| fdb("vx100").contains(&format!("02:00:00:00:00:0{n} {}", if groups { "nhid".into() } else { format!("dst {first}") }));
    c.set_remote_mac(100, [2, 0, 0, 0, 0, 1], None, to(MacDest::Segment(far))).unwrap();
    c.set_es_vteps(far, vec![v("10.0.0.2"), v("10.0.0.3")]).unwrap();
    eventually("balanced", || to_far(1, "10.0.0.2"));
    // In the bridge as well, but not static there: it has to age if the host moves here.
    let bridge = || fdb("vx100").lines().find(|l| l.starts_with("02:00:00:00:00:01") && l.contains("master br10")).map(String::from);
    eventually("in the bridge", || bridge().is_some_and(|l| l.contains("extern_learn") && !l.contains("static")));
    eventually("two endpoints", || endpoints(2));
    c.set_es_vteps(far, vec![v("10.0.0.3")]).unwrap();
    eventually("one endpoint", || endpoints(1) && to_far(1, "10.0.0.3"));
    c.set_es_vteps(far, vec![]).unwrap();
    eventually("none", || !fdb("vx100").contains("02:00:00:00:00:01") && endpoints(0));

    // One that another router has seen behind the segment that we share.
    c.set_remote_mac(100, [2, 0, 0, 0, 0, 2], None, to(MacDest::Segment(esi))).unwrap();
    eventually("on our own bond", || fdb("bond1").contains("02:00:00:00:00:02"));
    wait();
    assert!(!h.run("show evpn mac vni 100").unwrap().contains("02:00:00:00:00:02  local"));
    // It is heard here as well: announced, but not as a move.
    let send = |src: [u8; 6]| raw_frame("m1", &[&[0xff; 6][..], &src, &[0x88, 0xb5], &[0; 46]].concat());
    send([2, 0, 0, 0, 0, 2]);
    event(&ev, "heard here", |e| matches!(e, RibEvent::LocalMac(m) if m.mac[5] == 2 && m.seq <= 1 && m.esi == Some(esi)));

    // The bond fails: the others have it.
    c.set_es_vteps(esi, vec![v("10.0.0.2")]).unwrap();
    c.set_remote_mac(100, [2, 0, 0, 0, 0, 3], None, to(MacDest::Segment(esi))).unwrap();
    eventually("on the bond", || fdb("bond1").contains("02:00:00:00:00:03"));
    ip("link set m1 down");
    eventually("through the tunnel", || to_far(3, "10.0.0.2"));
    ip("link set m1 up");
    eventually("on the bond again", || fdb("bond1").contains("02:00:00:00:00:03") && !fdb("vx100").contains("02:00:00:00:00:03"));

    // Flooded frames.
    let nft = || String::from_utf8(Command::new("nft").args(["list", "ruleset"]).output().unwrap().stdout).unwrap();
    if have("nftables", Command::new("nft").args(["add", "table", "bridge", "probe"]).status().is_ok_and(|s| s.success())) {
        eventually("split horizon", || nft().contains("ip saddr 10.0.0.2 udp dport 4789"));
        c.set_es_df(esi, false).unwrap();
        eventually("not forwarding", || nft().contains("iifname \"vx100\" oifname \"bond1\""));
        c.set_es_df(esi, true).unwrap();
        eventually("forwarding", || !nft().contains("iifname"));
        drop(c);
        eventually("no filters", || !nft().contains("frr_evpn"));
    }

    // Cut off from the network.
    conf(&h, "interface u0\n evpn mh uplink");
    ip("link set u1 down");
    // By its members, or the other end would go on sending.
    eventually("bond held down", || !ip("link show m0").contains("UP") && ip("link show bond1").contains("NO-CARRIER"));
    wait();
    assert!(h.run("show running-config").unwrap().contains("es-df-pref 100\n no shutdown"));
    ip("link set u1 up");
    eventually("bond released", || ip("link show m0").contains(",UP") && ip("link show bond1").contains("LOWER_UP"));
    assert_eq!(net_index("bond1"), bond);
}

/// Events that come one after the other are read together, a little later. But who asks something
/// finds all that has happened before.
#[test]
fn many_events_at_once() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    ip("link add u0 type veth peer u1");
    ip("address add 10.0.0.1/24 dev u0");
    ip("link set u1 up");
    ip("link set u0 up");
    let batch = |lines: String| {
        let mut c = Command::new("ip").args(["-batch", "-"]).stdin(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(lines.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    };
    for i in 0..100 {
        batch((0..5).map(|n| format!("route add 20.{i}.{n}.0/24 via 10.0.0.9\n")).collect());
        let s = h.run("show ip route kernel").unwrap();
        assert!(s.contains(&format!("20.{i}.0.0/24")) && s.contains(&format!("20.{i}.4.0/24")), "{i}: {s}");
    }
    let n = 20_000;
    batch((0..n).map(|n| format!("route add 30.{}.{}.0/24 via 10.0.0.9\n", n / 256, n % 256)).collect());
    assert_eq!(h.run("show ip route kernel").unwrap().matches("/24").count(), 500 + n);
    ip("route del 20.0.0.0/24");
    // Nobody asks for it.
    eventually("route to go", || !h.run("show ip route kernel").unwrap().contains("20.0.0.0/24"));
}

/// What is configured counts, although the same was deleted right before: with a command, or on the
/// system.
#[test]
fn deleted_and_configured_again() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    let bridge = "interface br0\ninterface br0 type bridge\ninterface br0 ip address 10.0.1.1/24\n";
    let all = format!("{bridge}interface br1 type bridge\ninterface m0 type macvlan parent br0\ninterface m0 ip address 10.0.2.1/24
interface a0 type veth peer a1\ninterface a0 ip address 10.0.3.1/24\ninterface a0 master br1\ninterface a0 description old");
    conf(&h, &all);
    let there = |dev: &str, addr: &str| ip_ok(&format!("link show {dev}")) && ip(&format!("addr show {dev}")).contains(addr);
    let stays = |what: &str| {
        wait();
        let c = h.run("show running-config").unwrap();
        for (d, a) in [("br0", "10.0.1.1/24"), ("m0", "10.0.2.1/24"), ("a0", "10.0.3.1/24")] {
            assert!(there(d, a) && c.contains(a), "{what}: {d}\n{c}");
        }
        c
    };
    stays("at first");
    let at_once = |l: &str| {
        let r = h.configure(l.lines().map(String::from).collect());
        assert!(r.iter().all(|r| *r == Ok(String::new())), "{l}: {r:?}");
    };
    let one_by_one = |l: &str| l.lines().for_each(|l| assert_eq!(h.run(l), Ok(String::new()), "{l}"));
    let ways: [&dyn Fn(&str); 2] = [&at_once, &one_by_one];
    for (i, go) in ways.into_iter().enumerate() {
        let (old, new) = if i == 0 { ("br1", "br0") } else { ("br0", "br1") };
        go(&format!("no interface br0\n{bridge}interface a0 no ip address 10.0.3.1/24\ninterface a0 ip address 10.0.3.1/24"));
        stays("with commands");
        go(&format!("interface a0 no master {old}\ninterface a0 master {new}\ninterface a0 no description\ninterface a0 description new{i}"));
        let c = stays("settings");
        assert!(c.contains(&format!("description new{i}")) && ip("link show a0").contains(&format!("master {new}")), "{c}");
        ip("addr del 10.0.3.1/24 dev a0");
        ip("link del br0");
        go(&format!("{bridge}interface a0 ip address 10.0.3.1/24"));
        stays("on the system");
    }
    // Something else is no reason to bring them back.
    ip("link del br0");
    ip("addr del 10.0.3.1/24 dev a0");
    conf(&h, "interface a0 description x");
    wait();
    let c = h.run("show running-config").unwrap();
    assert!(!ip_ok("link show br0") && !there("a0", "10.0.3.1") && !c.contains("10.0.3.1") && !c.contains("10.0.1.1"), "{c}");
}

/// The kernel says of some settings only that something has changed. That is no reason to set
/// them again.
#[test]
fn a_bridge_comes_to_rest() {
    if !isolate() || !have_vxlan() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface u0\n type veth peer u1\n ip address 10.0.0.1/24\ninterface br10\n type bridge\ninterface vx100\n type vxlan 100 local 10.0.0.1\n master br10");
    let (c, ev) = bgp(&h);
    c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    event(&ev, "VNI", |e| matches!(e, RibEvent::Vni(_)));
    let quiet = || ip("-d link show vx100").contains("learning off");
    eventually("no learning", quiet);
    ip("link set vx100 type bridge_slave learning on");
    eventually("no learning again", quiet);
    wait();
    let mut c = router::Changes::new(&std::fs::File::open("/proc/thread-self/ns/net").unwrap());
    std::thread::sleep(Duration::from_millis(500));
    assert!(!c.all().contains(&libc::RTM_NEWLINK));
}

/// What is announced and kept for hosts that other routers of a segment have heard.
#[test]
fn evpn_shared_segment() {
    if !isolate() || !have_vxlan() || !can(module_api::kernel::Feature::EvpnMh) {
        return;
    }
    let far = Ns::new();
    far.cable("p0", "e0");
    let (_z, h) = start();
    conf(&h, "evpn mh startup-delay 3\nevpn mh mac-holdtime 3\nevpn mh neigh-holdtime 6\ninterface u0\n type veth peer u1\n ip address 10.0.0.1/24\n\
        interface br10\n type bridge\n ip address 10.10.0.1/24\ninterface vx100\n type vxlan 100 local 10.0.0.1\n master br10\n\
        interface p0\n master br10\n evpn mh es-id 7\n evpn mh es-sys-mac 00:11:22:33:44:55");
    let (c, ev) = bgp(&h);
    c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    let esi = [3, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 7];

    // One of them, or none.
    let shown = |w: &str| h.run(&format!("show evpn {w}")).map(|t| t.lines().filter(|l| l.contains("03:00:11:22:33:44:55:00:00:07") || l.contains("br10.")).count());
    eventually("one segment", || shown("es") == Ok(1));
    assert_eq!((shown("es 03:00:11:22:33:44:55:00:00:07"), shown("es detail"), shown("es-evi vni 100"), shown("es-evi vni 101")), (Ok(1), Ok(1), Ok(1), Ok(0)));
    let es = h.run("show evpn es detail").unwrap();
    for x in [" Type: Local\n", " Interface: p0\n", " DF preference: 32767\n", " VNI Count: 1: 100\n", " VTEPs: none\n"] {
        assert!(es.contains(x), "{x} in {es}");
    }
    assert!(shown("es 03:00:11:22:33:44:55:00:00:08").is_err() && shown("es 7").is_err());
    let all = shown("access-vlan").unwrap();
    assert!(all > 0 && shown("access-vlan detail") == Ok(all) && shown("access-vlan nope 1") == Ok(0));

    // Down at first, until the network has had time to find its way here.
    event(&ev, "held down", |e| matches!(e, RibEvent::Segment(s) if s.esi == esi && !s.up && s.vnis == [100]));
    let mh = h.run("show evpn").unwrap();
    assert!(mh.contains("startup-delay: 3s, start-delay-timer: 00:00:0") && mh.contains("protodown reasons: startup-delay"), "{mh}");
    event(&ev, "released", |e| matches!(e, RibEvent::Segment(s) if s.up));
    let mh = h.run("show evpn").unwrap();
    assert!(mh.starts_with("L2 VNIs: 1\nL3 VNIs: 0\nEVPN MH:\n  mac-holdtime: 3s, neigh-holdtime: 6s\n") && mh.contains("timer: --:--:--") && !mh.contains("reasons"), "{mh}");

    // Heard by another router: on the port here too, and announced for it.
    let fdb = || String::from_utf8(Command::new("bridge").args(["fdb", "show", "dev", "p0"]).output().unwrap().stdout).unwrap();
    let text = |m: Mac| m.map(|b| format!("{b:02x}")).join(":");
    let there = |proxy| Some(RemoteMac { dest: MacDest::Segment(esi), flags: MacFlags { proxy, ..Default::default() }, seq: 4 });
    let announced = |what: &str, m: Mac, ip: Option<std::net::IpAddr>, proxy: bool| {
        event(&ev, what, |e| matches!(e, RibEvent::LocalMac(l) if (l.mac, l.ip, l.flags.proxy) == (m, ip, proxy) && l.seq == 4 && l.esi == Some(esi)));
    };
    let gone = |what: &str, m: Mac, ip: Option<std::net::IpAddr>| drop(event(&ev, what, |e| matches!(e, RibEvent::LocalMacGone { mac, ip: i, .. } if (*mac, *i) == (m, ip))));
    let (m1, m2) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    c.set_remote_mac(100, m1, None, there(false)).unwrap();
    announced("for the other one", m1, None, true);
    eventually("on the port", || fdb().contains(&text(m1)));
    // No longer heard there: kept for a while. That it is repeated does not make it last.
    let since = Instant::now();
    c.set_remote_mac(100, m1, None, there(true)).unwrap();
    std::thread::sleep(Duration::from_millis(1000));
    c.set_remote_mac(100, m1, None, None).unwrap();
    wait();
    let show = h.run(&format!("show evpn mac vni 100 mac {}", text(m1))).unwrap();
    assert!(show.contains(" Sync-info: local-inactive peer-active (ht: 00:00:0"), "{show}");
    assert!(fdb().contains(&text(m1)));
    gone("in the end", m1, None);
    assert!((2500..4500).contains(&since.elapsed().as_millis()), "{:?}", since.elapsed());
    eventually("off the port", || !fdb().contains(&text(m1)));

    // A host that is heard here takes over, without having moved.
    c.set_remote_mac(100, m2, None, there(false)).unwrap();
    announced("for the other one", m2, None, true);
    // The kernel does not count what arrives in the very tick in which the entry is made.
    eventually("on the port", || fdb().contains(&text(m2)));
    wait();
    far.run(move || raw_frame("e0", &[&[0xff; 6][..], &m2, &[0x88, 0xb5], &[0; 46]].concat()));
    announced("heard here", m2, None, false);
    c.set_remote_mac(100, m2, None, None).unwrap();
    wait();
    assert!(ev.try_iter().all(|e| !matches!(e, RibEvent::LocalMacGone { .. })));

    // Of one that only the other router knows by its address, the kernel asks when it is
    // gone there. One that does not answer is kept for the time that is set.
    let (a3, a4) = ("10.10.0.3".parse().unwrap(), "10.10.0.4".parse().unwrap());
    let (m3, m4) = ([2, 0, 0, 0, 0, 3], [2, 0, 0, 0, 0, 4]);
    far.run(move || {
        ip("link set e0 address 02:00:00:00:00:03 up");
        ip("addr add 10.10.0.3/24 dev e0")
    });
    for (m, a) in [(m3, a3), (m4, a4)] {
        c.set_remote_mac(100, m, Some(a), there(false)).unwrap();
        announced("neighbor", m, Some(a), true);
    }
    let neigh = || ip("neigh show dev br10");
    eventually("neighbors", || neigh().contains("10.10.0.3 lladdr 02:00:00:00:00:03 extern_learn") && neigh().contains("10.10.0.4 lladdr 02:00:00:00:00:04 extern_learn"));
    for (m, a) in [(m3, a3), (m4, a4)] {
        c.set_remote_mac(100, m, Some(a), None).unwrap();
    }
    announced("it has answered", m3, Some(a3), false);
    eventually("no answer", || neigh().contains("10.10.0.4 lladdr 02:00:00:00:00:04 extern_learn"));
    let show = h.run("show evpn arp-cache vni 100 ip 10.10.0.4 json").unwrap();
    assert!(show.contains("\"peerActive\":true") && show.contains("\"peerActiveHold\":\"00:00:0"), "{show}");
    gone("no longer kept", m4, Some(a4));
    eventually("no neighbor", || !neigh().contains("10.10.0.4 "));
    assert!(neigh().contains("10.10.0.3 "));

    // In bypass it is a port like others, and hosts of the segment are elsewhere.
    c.set_es_vteps(esi, vec!["10.0.0.2".parse().unwrap()]).unwrap();
    c.set_remote_mac(100, m1, None, there(false)).unwrap();
    announced("for the other one", m1, None, true);
    conf(&h, "interface p0\n evpn mh bypass");
    event(&ev, "bypass", |e| matches!(e, RibEvent::Segment(s) if s.bypass));
    eventually("through the tunnel", || !fdb().contains(&text(m1)) && ip("nexthop").contains("fdb"));
    gone("not here", m1, None);
    event(&ev, "without a segment", |e| matches!(e, RibEvent::LocalMac(l) if l.mac == m3 && l.esi.is_none()));
    conf(&h, "interface p0\n no evpn mh bypass");
    announced("again", m1, None, true);

    // An older sequence number.
    let seq = |seq| Some(RemoteMac { dest: MacDest::Vtep(if seq == 9 { "10.0.0.2" } else { "10.0.0.3" }.parse().unwrap()), flags: MacFlags::default(), seq });
    let m5 = [2, 0, 0, 0, 0, 5];
    let at = |vtep: &str| h.run("show evpn mac vni 100").unwrap().contains(&format!("{}  remote  {vtep} ", text(m5)));
    conf(&h, "no evpn accept-bgp-seq");
    c.set_remote_mac(100, m5, None, seq(9)).unwrap();
    c.set_remote_mac(100, m5, None, seq(8)).unwrap();
    eventually("the newer one", || at("10.0.0.2"));
    wait();
    assert!(at("10.0.0.2"));
    conf(&h, "evpn accept-bgp-seq");
    c.set_remote_mac(100, m5, None, seq(7)).unwrap();
    eventually("what BGP says", || at("10.0.0.3"));

    // One that has fallen silent is forgotten, in the kernel as well. The one that others
    // hear stays.
    ip("link set br10 type bridge ageing_time 100");
    gone("silent", m2, None);
    eventually("no entry", || !fdb().contains(&text(m2)));
    assert!(fdb().contains(&text(m1)));

    // Without BGP nobody waits for anybody.
    drop(c);
    eventually("nothing left", || !fdb().contains(&text(m1)) && !h.run("show evpn mac vni 100").unwrap().contains("  remote  "));
    let r = h.run("show running-config").unwrap();
    assert!(r.contains("evpn mh mac-holdtime 3\nevpn mh neigh-holdtime 6\nevpn mh startup-delay 3\n"), "{r}");
    conf(&h, "no evpn mh mac-holdtime\nno evpn mh neigh-holdtime 6\nno evpn mh startup-delay\nevpn mh redirect-off");
    let r = h.run("show running-config").unwrap();
    assert!(!r.contains("holdtime") && !r.contains("startup") && r.contains("\nevpn mh redirect-off\n"), "{r}");
    assert!(h.run("evpn mh startup-delay 3601").is_err());
}

/// When segments are held down, and that a new process takes over without it.
#[test]
fn evpn_startup_delay() {
    if !isolate() || !have_vxlan() || !can(module_api::kernel::Feature::EvpnMh) {
        return;
    }
    ip("link add u0 type veth peer name u1");
    ip("link set u0 up");
    ip("link set u1 up");
    ip("link add m0 link u1 type macvlan mode private");
    ip("link set m0 up");
    let down = || ip("link show m0").contains("protodown on");
    // Left behind by a process that has died.
    ip("link set m0 protodown_reason 7 on");
    ip("link set m0 protodown on");
    assert!(down());
    let text = "evpn mh startup-delay 60\ninterface m0\n evpn mh es-id 00:01:02:03:04:05:06:07:08:09";
    let timer = |h: &Handle| !h.run("show evpn").unwrap().contains("start-delay-timer: --:--:--");
    let on = |z: &Zebra| {
        let (c, ev) = bgp(&z.handle());
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
        (c, ev)
    };
    let z = Zebra::start(Options { graceful: Duration::from_secs(1), ..Default::default() }).unwrap();
    let _c = on(&z);
    conf(&z.handle(), text);
    eventually("released", || !down());
    assert!(!timer(&z.handle()));
    // Without a way into the network, and for a while after that.
    conf(&z.handle(), "interface u0\n evpn mh uplink");
    wait();
    assert!(!down());
    ip("link set u0 down");
    eventually("isolated", || down() && z.handle().run("show evpn").unwrap().contains("uplink-active-cnt: 0\n  protodown reasons: uplinks-down\n"));
    ip("link set u0 up");
    eventually("back", || timer(&z.handle()));
    assert!(down());
    conf(&z.handle(), "evpn mh startup-delay 1");
    eventually("over", || !down() && !timer(&z.handle()));
    // No longer a segment: nothing holds it.
    conf(&z.handle(), "evpn mh startup-delay 60");
    ip("link set u0 down");
    eventually("isolated", down);
    conf(&z.handle(), "interface m0\n no evpn mh es-id");
    eventually("released", || !down());
    drop((_c, z));

    let z = Zebra::start(Options::default()).unwrap();
    let _c = on(&z);
    conf(&z.handle(), text);
    eventually("a new start", || down() && timer(&z.handle()));
    drop((_c, z));
    assert!(!down());
}

/// The kernel gets a way out for a port that fails, if it can use one.
#[test]
fn evpn_backup_of_a_port() {
    if !isolate() || !have_vxlan() || !can(module_api::kernel::Feature::EvpnMh) || !have("VLANs in bridges", ip_ok("link add probe type bridge vlan_filtering 1") && ip_ok("link del probe")) {
        return;
    }
    shared_tunnel("10.0.0.1", &[(10, 1010)]);
    ip("link add p0 type veth peer name p1");
    ip("link set p1 up");
    ip("link set p0 up master br0");
    assert!(Command::new("bridge").args(["vlan", "add", "dev", "p0", "vid", "10", "pvid", "untagged"]).status().unwrap().success());
    let (z, h) = start();
    conf(&h, "evpn mh startup-delay 0\ninterface lo\n ip address 10.0.0.1/32\ninterface p0\n evpn mh es-id 00:01:02:03:04:05:06:07:08:09");
    let (c, ev) = bgp(&h);
    c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
    event(&ev, "segment", |e| matches!(e, RibEvent::Segment(s) if s.up && s.vnis == [1010]));
    let esi = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let backup = || String::from_utf8(Command::new("bridge").args(["-d", "link", "show", "dev", "p0"]).output().unwrap().stdout).unwrap().contains("backup_port vx0");
    assert!(!backup());
    c.set_es_vteps(esi, vec!["10.0.0.2".parse().unwrap()]).unwrap();
    // Since Linux 6.6. Before, such a segment is as with `redirect-off`.
    wait();
    if !backup() && std::env::var_os("ZEBRA_TEST_ALL").is_none() {
        return;
    }
    eventually("backup", backup);
    conf(&h, "evpn mh redirect-off");
    eventually("none by configuration", || !backup());
    conf(&h, "no evpn mh redirect-off");
    eventually("again", backup);
    c.set_es_vteps(esi, vec![]).unwrap();
    eventually("nobody else", || !backup());
    c.set_es_vteps(esi, vec!["10.0.0.2".parse().unwrap()]).unwrap();
    eventually("once more", backup);
    drop(z);
    assert!(!backup());
}

/// Routing through an L3 VNI of the default VRF.
#[test]
fn evpn_routing_without_a_vrf() {
    if !isolate() || !have_vxlan() {
        return;
    }
    let b = Ns::new();
    b.cable("u0", "u0");
    let (_za, a) = start();
    conf(&a, "ip forwarding\nvni 500\ninterface lo\n ip address 192.168.1.1/32\ninterface u0\n ip address 10.0.0.1/24\ninterface br500\n type bridge\ninterface vx500\n type vxlan 500 local 10.0.0.1\n master br500");
    let (_zb, hb) = run_there(&b, "ip forwarding\nvni 500\ninterface lo\n ip address 192.168.2.1/32\ninterface u0\n ip address 10.0.0.2/24\ninterface br500\n type bridge\ninterface vx500\n type vxlan 500 local 10.0.0.2\n master br500");
    let (ca, ea) = bgp(&a);
    let (cb, eb) = bgp(&hb);
    let up = |c: &dyn RibClient, ev: &Receiver<RibEvent>, only: bool| {
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
        match event(ev, "L3 VNI", |e| matches!(e, RibEvent::Vni(v) if v.up && v.l3 && v.vrf == VrfId::DEFAULT && v.prefixes_only == only)) {
            RibEvent::Vni(v) => v.router_mac.unwrap(),
            _ => unreachable!(),
        }
    };
    let (ma, mb) = (up(&*ca, &ea, false), up(&*cb, &eb, false));
    let route = |c: &dyn RibClient, vtep: &str, router_mac: Mac, prefix: &str| {
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let n = NextHop::gateway(vtep.parse().unwrap()).with_encap(Encap::Vxlan { vni: 500, router_mac });
        let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![n], true), 20));
        b.add(p(prefix), a);
        c.submit(b).unwrap();
    };
    route(&*ca, "10.0.0.2", mb, "192.168.2.1/32");
    route(&*cb, "10.0.0.1", ma, "192.168.1.1/32");
    reaches(None, "192.168.1.1:0", &b, None, "192.168.2.1:5000");
    assert!(ip("route show 192.168.2.1").contains("dev br500"), "{}", ip("route"));
    let hop = a.run("show evpn next-hops vni 500 ip 10.0.0.2").unwrap();
    assert!(hop.starts_with("Ip: 10.0.0.2\n  RMAC: ") && hop.ends_with("  Refcount: 1\n  Prefixes:\n    192.168.2.1/32 (paths: 1)\n"), "{hop}");
    let mac = mb.map(|b| format!("{b:02x}")).join(":");
    assert!(a.run(&format!("show evpn rmac vni 500 mac {mac} json")).unwrap().contains("\"vtepIp\":\"10.0.0.2\""));
    assert!(a.run("show evpn next-hops vni 500 ip 10.0.0.9").is_err());
    assert_eq!(a.run("show evpn next-hops svd").unwrap().lines().count(), 2);

    assert!(a.run("vrf RED vni 500").is_err());
    conf(&a, "vni 500 prefix-routes-only");
    event(&ea, "prefixes only", |e| matches!(e, RibEvent::Vni(v) if v.prefixes_only));
    assert!(a.run("show running-config").unwrap().contains("\nvni 500 prefix-routes-only\n"));
    conf(&a, "no vni 500");
    event(&ea, "an ordinary network", |e| matches!(e, RibEvent::Vni(v) if !v.l3 && !v.prefixes_only));
    assert!(!a.run("show running-config").unwrap().contains("vni 500"));
}

/// The shares of the paths to a next hop, or that of the next hop itself.
#[test]
fn weights_of_the_underlay() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "ip route 192.0.2.1/32 10.0.1.2 weight 3\nip route 192.0.2.1/32 10.0.2.2 weight 5");
    let (c, _ev) = bgp(&h);
    let route = |weight: u8, underlay_weights: bool| {
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let mut g = NextHopGroup::new(vec![NextHop { weight, ..NextHop::gateway("192.0.2.1".parse().unwrap()) }], true);
        g.underlay_weights = underlay_weights;
        let a = b.attrs(RouteAttrs::new(g, 200));
        b.add(p("20.0.0.0/8"), a);
        c.submit(b).unwrap();
    };
    let has = |x: u8, y: u8| {
        let r = ip("route show 20.0.0.0/8");
        r.contains(&format!("via 10.0.1.2 dev a0 weight {x}")) && r.contains(&format!("via 10.0.2.2 dev b0 weight {y}"))
    };
    route(1, false);
    eventually("its own", || has(1, 1));
    route(1, true);
    eventually("those of the underlay", || has(3, 5));
}

fn raw_frame(dev: &str, f: &[u8]) {
    use sys::message::{send, Control};
    let s = socket2::Socket::new(socket2::Domain::PACKET, socket2::Type::RAW, None).unwrap();
    let to = sys::Link { ifindex: net_index(dev), len: 6, ..Default::default() };
    assert_eq!(send(&s, &to.into(), &[std::io::IoSlice::new(f)], &Control::<0>::default()).unwrap(), f.len());
}

/// An L3VPN over SRv6, with micro-segments on one side and a transit segment.
#[test]
fn srv6_vpn() {
    if !isolate() || !have_v6() || !have_vrf() || !can(module_api::kernel::Feature::Usid) || !can(module_api::kernel::Feature::SegmentsV4) {
        return;
    }
    let far = Ns::new();
    far.cable("a0", "b0");
    let (_z, h) = start();
    conf(&h, "ipv6 forwarding\nvrf RED\n table 10\ninterface r0\n type dummy\n ip address 192.168.1.1/24\n ipv6 address 2001:db8:1::1/64\n master RED\n\
        interface a0\n ipv6 address 2001:db8::1/64\nipv6 route fc00:0:2::/48 2001:db8::2\n\
        segment-routing\n srv6\n  encapsulation\n   source-address 2001:db8::1\n  locators\n   locator MAIN\n    prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16\n    behavior usid");
    let (_f, hf) = run_there(&far, "ipv6 forwarding\nvrf RED\n table 10\ninterface r0\n type dummy\n ip address 192.168.2.1/24\n ipv6 address 2001:db8:2::1/64\n master RED\n\
        interface b0\n ipv6 address 2001:db8::2/64\nipv6 route fc00:0:1::/48 2001:db8::1\n\
        segment-routing\n srv6\n  locators\n   locator MAIN\n    prefix fc00:0:2::/64 block-len 40 node-len 24");
    let (c, ev) = bgp(&h);
    let (cf, evf) = bgp(&hf);
    for x in [&c, &cf] {
        x.subscribe(Subscription { locators: true, static_sids: true, ..Default::default() }).unwrap();
    }
    event(&ev, "locator", |e| matches!(e, RibEvent::Locator(l) if l.usid && l.prefix == p("fc00:0:1::/48") && (l.block_len, l.node_len, l.func_len) == (32, 16, 16)));
    event(&evf, "locator", |e| matches!(e, RibEvent::Locator(l) if !l.usid && (l.block_len, l.node_len) == (40, 24)));

    let (vrf, vrf_far) = (VrfId(net_index("RED")), VrfId(far.run(|| net_index("RED"))));
    let v6 = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap();
    c.set_sid(v6("fc00:0:1:e000::"), Some(SidAction::EndDt46(vrf))).unwrap();
    cf.set_sid(v6("fc00:0:2::44"), Some(SidAction::EndDt4(vrf_far))).unwrap();
    cf.set_sid(v6("fc00:0:2::66"), Some(SidAction::EndDt6(vrf_far))).unwrap();
    cf.set_sid(v6("fc00:0:2::1"), Some(SidAction::End)).unwrap();
    let sids = || ip("-6 route show table main");
    eventually("SID", || sids().contains("fc00:0:1:e000::/64  encap seg6local action End.DT46 vrftable 10 dev RED proto bgp metric 10"));
    eventually("SIDs there", || far.run(|| ip("-6 route show table main")).matches("seg6local").count() == 3);

    let route = |c: &dyn RibClient, vrf, segs: &[&str], prefix: &str| {
        let mut b = RouteBatch::new(vrf);
        let s = Segments::new(&segs.iter().map(|s| s.parse().unwrap()).collect::<Vec<_>>()).unwrap();
        let n = NextHop { vrf: Some(VrfId::DEFAULT), ..NextHop::interface(0) }.with_encap(Encap::Srv6(s));
        let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![n], true), 200));
        b.add(p(prefix), a);
        c.submit(b).unwrap();
    };
    // The first one goes through a transit segment on the same router.
    route(&*c, vrf, &["fc00:0:2::1", "fc00:0:2::44"], "192.168.2.0/24");
    route(&*c, vrf, &["fc00:0:2::66"], "2001:db8:2::/64");
    route(&*cf, vrf_far, &["fc00:0:1:e000::"], "192.168.1.0/24");
    route(&*cf, vrf_far, &["fc00:0:1:e000::"], "2001:db8:1::/64");
    reaches(Some("RED"), "192.168.1.1:0", &far, Some("RED"), "192.168.2.1:5000");
    reaches(Some("RED"), "[2001:db8:1::1]:0", &far, Some("RED"), "[2001:db8:2::1]:5000");
    assert!(h.run("show segment-routing srv6 locator").unwrap().contains("MAIN"));

    // Deleted by others, lost with the VRF, and withdrawn.
    ip("-6 route del fc00:0:1:e000::/64 metric 10");
    eventually("back", || sids().contains("End.DT46"));
    conf(&h, "segment-routing\n srv6\n  static-sids\n   sid fc00:0:1::/48 locator MAIN behavior uN\n   sid fc00:0:1:fe00::/64 locator MAIN behavior uDT6 vrf RED");
    eventually("static", || sids().contains("fc00:0:1::/48  encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0"));
    let end = |e: &RibEvent| matches!(e, RibEvent::StaticSid(s) if s.sid == v6("fc00:0:1::") && s.action == SidAction::End && s.locator.as_ref().is_some_and(|l| l.usid));
    event(&ev, "static segment", end);
    c.set_sid(v6("fc00:0:1:e001::"), Some(SidAction::EndX { gateway: "2001:db8::2".parse().unwrap(), ifindex: net_index("a0") })).unwrap();
    eventually("adjacency", || sids().contains("fc00:0:1:e001::/64  encap seg6local action End.X nh6 2001:db8::2 "));
    c.set_sid(v6("fc00:0:1:e002::"), Some(SidAction::EndDt4(VrfId::DEFAULT))).unwrap();
    event(&ev, "refused", |e| matches!(e, RibEvent::SidFailed { sid, .. } if *sid == v6("fc00:0:1:e002::")));
    conf(&h, "no vrf RED");
    eventually("gone with the VRF", || !sids().contains("DT"));
    event(&ev, "static segment gone", |e| matches!(e, RibEvent::StaticSidGone { sid } if *sid == v6("fc00:0:1:fe00::")));
    let r = h.run("show running-config").unwrap();
    assert!(r.contains("   locator MAIN\n    prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16\n    behavior usid\n") && r.contains("behavior uDT6 vrf RED"), "{r}");
    conf(&h, "segment-routing\n srv6\n  locators\n   no locator MAIN");
    event(&ev, "locator gone", |e| matches!(e, RibEvent::LocatorGone { .. }));
    drop(_z);
    assert!(!sids().contains("seg6local") && !ip("link").contains("sr0"));
}

/// What kernels can do that know neither micro-segments nor IPv4 in segments of VRFs: a
/// host here reaches one behind another router, both in VRFs.
#[test]
fn srv6_for_ipv6_only() {
    if !isolate() || !have_v6() || !have_vrf() || !can(module_api::kernel::Feature::Srv6) {
        return;
    }
    let (far, host) = (Ns::new(), Ns::new());
    far.cable("a0", "b0");
    let tid = host.tid;
    far.run(move || {
        ip(&format!("link add h0 type veth peer name e0 netns {tid}"));
        ip("link set h0 up");
    });
    host.run(|| {
        ip("link set e0 up");
        ip("addr add 2001:db8:2::2/64 dev e0 nodad");
        ip("route add default via 2001:db8:2::1");
    });
    let srv6 = |prefix: &str| format!("segment-routing\n srv6\n  locators\n   locator MAIN\n    prefix {prefix} block-len 40 node-len 24\n    flavor psp");
    let (_z, h) = start();
    conf(&h, "ipv6 forwarding\nvrf RED\n table 10\ninterface r0\n type dummy\n ipv6 address 2001:db8:1::1/64\n master RED\ninterface a0\n ipv6 address 2001:db8::1/64\nipv6 route fc00:0:2::/48 2001:db8::2");
    conf(&h, &srv6("fc00:0:1::/64"));
    let (_f, hf) = run_there(&far, "ipv6 forwarding\nvrf RED\n table 10\ninterface h0\n ipv6 address 2001:db8:2::1/64\n master RED\ninterface b0\n ipv6 address 2001:db8::2/64\nipv6 route fc00:0:1::/48 2001:db8::1");
    let far_conf = srv6("fc00:0:2::/64");
    let hf2 = hf.clone();
    far.run(move || conf(&hf2, &far_conf));
    let ((c, _ev), (cf, _evf)) = (bgp(&h), bgp(&hf));
    let (vrf, vrf_far) = (VrfId(net_index("RED")), VrfId(far.run(|| net_index("RED"))));
    let v6 = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap();
    cf.set_sid(v6("fc00:0:2::1"), Some(SidAction::End)).unwrap();
    cf.set_sid(v6("fc00:0:2::66"), Some(SidAction::EndDt6(vrf_far))).unwrap();
    eventually("segments", || far.run(|| ip("-6 route show table main")).matches("seg6local").count() == 2);
    let mut b = RouteBatch::new(vrf);
    let s = Segments::new(&[v6("fc00:0:2::1"), v6("fc00:0:2::66")]).unwrap();
    let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![NextHop { vrf: Some(VrfId::DEFAULT), ..NextHop::interface(0) }.with_encap(Encap::Srv6(s))], true), 200));
    b.add(p("2001:db8:2::/64"), a);
    c.submit(b).unwrap();
    reaches(Some("RED"), "[2001:db8:1::1]:0", &host, None, "[2001:db8:2::2]:5000");
    // Written once, not again and again.
    let show = || far.run(|| ip("-6 route show table main"));
    let before = show();
    hf.run("resync").unwrap();
    wait();
    assert_eq!(show(), before);
}

/// A router with a host (this namespace) on one side and two others that both
/// answer for 99.0.0.1.
fn two_ways() -> (Ns, Ns, Ns, Zebra, Handle) {
    let (r, g1, g2) = (Ns::new(), Ns::new(), Ns::new());
    r.cable("e0", "p1");
    ip("addr add 10.1.0.2/24 dev e0");
    ip("route add default via 10.1.0.1");
    for (g, dev, there, addr) in [(&g1, "p2", "10.2.0.2/24", "10.2.0.1"), (&g2, "p3", "10.3.0.2/24", "10.3.0.1")] {
        let tid = g.tid;
        r.run(move || {
            ip(&format!("link add {dev} type veth peer name e0 netns {tid}"));
            ip(&format!("link set {dev} up"));
        });
        g.run(move || {
            ip(&format!("addr add {there} dev e0"));
            ip("link set e0 up");
            ip(&format!("route add default via {addr}"));
            ip("addr add 99.0.0.1/32 dev lo")
        });
    }
    let (z, h) = run_there(&r, "ip forwarding\ninterface p1\n ip address 10.1.0.1/24\ninterface p2\n ip address 10.2.0.1/24\ninterface p3\n ip address 10.3.0.1/24\nip route 99.0.0.0/24 10.2.0.2");
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5000");
    (r, g1, g2, z, h)
}

/// Packets to `dst` do not get to `to`.
#[track_caller]
fn blocked(to: &Ns, dst: &'static str) {
    assert!(!arrives(to, dst), "{dst} was reached");
}

fn arrives(to: &Ns, dst: &'static str) -> bool {
    let tx = udp("10.1.0.2:0", None);
    let rx = to.run(move || udp(dst, None));
    rx.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    for _ in 0..5 {
        let _ = tx.send_to(b"hello", dst);
    }
    rx.recv_from(&mut [0; 16]).is_ok()
}

#[test]
fn policy_routing() {
    if !isolate() || !can(module_api::kernel::Feature::RulePorts) {
        return;
    }
    let (r, g1, g2, z, h) = two_ways();
    conf(&h, "nexthop-group G\n nexthop 10.3.0.2\npbr-map M seq 5\n match dst-ip 99.0.0.0/24\n match dst-port 5001\n match ip-protocol udp\n set nexthop-group G\n\
        pbr-map M seq 6\n match src-ip 10.1.0.0/24\n match dst-port 5002\n match ip-protocol udp\n set nexthop 10.3.0.2\ninterface p1\n pbr-policy M");
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5001");
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5002");
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5000");
    let rules = || r.run(|| ip("rule"));
    assert!(rules().contains("304:	from all to 99.0.0.0/24 iif p1") && rules().contains("dport 5001 lookup 10000 proto zebra"), "{}", rules());
    assert!(h.run("show pbr map").unwrap().contains("pbr-map M seq 5 rule 304"));
    let lines = |w: &str| h.run(&format!("show pbr {w}")).unwrap().lines().count();
    assert_eq!((lines("interface p1"), lines("interface p2"), lines("nexthop-groups G"), lines("nexthop-groups X")), (1, 0, 2, 0));

    // A rule deleted by others returns.
    r.run(|| ip("rule del prio 304"));
    eventually("rule is back", || rules().contains("304:"));
    // Without a usable next hop packets go the normal way.
    r.run(|| ip("link set p3 down"));
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5001");
    r.run(|| ip("link set p3 up"));
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5001");

    let c = h.run("show running-config").unwrap();
    for x in ["nexthop-group G\n nexthop 10.3.0.2\nexit", "pbr-map M seq 5\n match dst-ip 99.0.0.0/24\n match ip-protocol 17\n match dst-port 5001\n set nexthop-group G\nexit", " pbr-policy M\n"] {
        assert!(c.contains(x), "{x} in {c}");
    }
    conf(&h, "no pbr-map M seq 5");
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5001");
    // Old kernels cannot do this. The rule must not catch other packets then.
    never_reaches(&g2, "99.0.0.1:5001", || {
        conf(&h, "pbr-map M seq 7\n match dscp cs3\n set nexthop 10.3.0.2");
        eventually("done, or refused", || rules().contains("306:") || h.run("show pbr map").unwrap().contains(" refused: "));
        std::thread::sleep(Duration::from_millis(200));
    });
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5001");
    assert!(h.run("pbr-map M seq 6 match dst-port 0").is_err());
    drop(z);
    assert!(!rules().contains("zebra"));
}

#[test]
fn flowspec() {
    if !isolate() || !have_nft() {
        return;
    }
    let (r, g1, g2, z, h) = two_ways();
    let (c, _ev) = bgp(&h);
    let rule = |port, actions| FlowRule {
        ipv6: false,
        matches: vec![FlowMatch::Destination(p("99.0.0.0/24")), FlowMatch::Protocol(vec![(17, 17)]), FlowMatch::DestinationPort(vec![(port, port)])],
        actions,
        interfaces: vec![],
    };
    let to = Some("10.3.0.2".parse().unwrap());
    let every = |ipv6, port| FlowRule {
        ipv6,
        matches: vec![
            FlowMatch::Source(p(if ipv6 { "2001:db8::/32" } else { "10.0.0.0/8" })), FlowMatch::Port(vec![(port, port), (6000, 6100)]), FlowMatch::SourcePort(vec![(1, 65535)]),
            FlowMatch::Length(vec![(20, 1500)]), FlowMatch::Dscp(vec![(0, 63)]), FlowMatch::Fragment(vec![FragmentKind::NotFragment]),
        ],
        actions: FlowActions { rate_bytes: Some(0), ..Default::default() },
        interfaces: vec![],
    };
    c.set_flows(VrfId::DEFAULT, vec![
        rule(5001, FlowActions { rate_bytes: Some(0), ..Default::default() }),
        rule(5002, FlowActions { redirect_to: to, ..Default::default() }),
        // Goes on to the next one, which drops it.
        rule(5003, FlowActions { redirect_to: to, set_dscp: Some(8), continue_: true, ..Default::default() }),
        rule(5003, FlowActions { rate_packets: Some(0), ..Default::default() }),
        rule(5004, FlowActions { rate_bytes: Some(1_000_000), rate_packets: Some(100_000), ..Default::default() }),
        every(false, 5005),
        every(true, 5005),
        FlowRule { ipv6: false, matches: vec![FlowMatch::IcmpType(vec![(8, 8)]), FlowMatch::IcmpCode(vec![(0, 0)])], actions: FlowActions::default(), interfaces: vec![] },
        FlowRule { ipv6: false, matches: vec![FlowMatch::TcpFlags(vec![(0x12, 0x02)])], actions: FlowActions::default(), interfaces: vec![] },
        FlowRule { ipv6: false, matches: vec![FlowMatch::Fragment(vec![FragmentKind::DontFragment, FragmentKind::IsFragment, FragmentKind::First, FragmentKind::Last])], actions: FlowActions { continue_: true, ..Default::default() }, interfaces: vec![] },
        FlowRule { ipv6: true, matches: vec![FlowMatch::IcmpType(vec![(128, 129)]), FlowMatch::Fragment(vec![FragmentKind::IsFragment, FragmentKind::First, FragmentKind::Last])], actions: FlowActions::default(), interfaces: vec![] },
        FlowRule {
            ipv6: true,
            matches: vec![
                FlowMatch::DestinationBits { mask: "0:ff::".parse().unwrap(), value: "0:12::".parse().unwrap() }, FlowMatch::SourceBits { mask: "::7f".parse().unwrap(), value: "::5".parse().unwrap() },
                FlowMatch::FlowLabel(vec![(5, 9), (0xffff0, 0xfffff)]),
            ],
            actions: FlowActions::default(),
            interfaces: vec![],
        },
    ]).unwrap();
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5002");
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5000");
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5004");
    for d in ["99.0.0.1:5001", "99.0.0.1:5003", "99.0.0.1:5005"] {
        blocked(&g1, d);
        blocked(&g2, d);
    }
    drop(c);
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5001");
    eventually("rules gone", || !r.run(|| ip("rule")).contains("zebra"));

    if have_vrf() {
        conf(&h, "vrf RED\n table 77\ninterface p3\n master RED\nip route 99.0.0.0/24 10.3.0.2 vrf RED");
        let (c, _ev) = bgp(&h);
        let red = VrfId(r.run(|| net_index("RED")));
        c.set_flows(VrfId::DEFAULT, vec![rule(5001, FlowActions { redirect_vrf: Some(red), ..Default::default() })]).unwrap();
        reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5001");
        // The other direction arrives in the VRF.
        c.set_flows(red, vec![FlowRule { ipv6: false, matches: vec![], actions: FlowActions { rate_bytes: Some(0), ..Default::default() }, interfaces: vec![] }]).unwrap();
        eventually("filter in the VRF", || r.run(|| String::from_utf8(Command::new("nft").args(["list", "table", "inet", "frr_flowspec"]).output().unwrap().stdout).unwrap()).contains("iifname \"p3\" jump"));
        reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5001");
    }
    drop(z);
    assert!(!r.run(|| String::from_utf8(Command::new("nft").args(["list", "tables"]).output().unwrap().stdout).unwrap()).contains("frr"));
}

/// Filters work from the first moment. Only those from Flowspec that a previous process has
/// left wait for the end of the restart, if BGP does not say that it has them all.
#[test]
fn filters_and_restart() {
    if !isolate() || !have_nft() {
        return;
    }
    let (r, g1, g2, z, _) = two_ways();
    drop(z);
    let again = |graceful| {
        let opt = Options { graceful: Duration::from_secs(graceful), retain: true, wait: true, ..Default::default() };
        let z = r.run(move || Zebra::start(opt).unwrap());
        conf(&z.handle(), "ip route 99.0.0.0/24 10.2.0.2");
        z
    };
    let tables = || r.run(|| String::from_utf8(Command::new("nft").args(["list", "tables"]).output().unwrap().stdout).unwrap());
    let drops = |port| FlowRule {
        ipv6: false,
        matches: vec![FlowMatch::DestinationPort(vec![(port, port)])],
        actions: FlowActions { rate_bytes: Some(0), ..Default::default() },
        interfaces: vec![],
    };

    // Nothing there from before.
    let z = again(600);
    let (c, _ev) = bgp(&z.handle());
    // Without BGP by then, nothing would be expected of it.
    z.handle().loaded(true);
    c.set_flows(VrfId::DEFAULT, vec![drops(5001)]).unwrap();
    eventually("first filter", || tables().contains("inet frr_flowspec"));
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5000");
    blocked(&g1, "99.0.0.1:5001");
    // Changes too.
    c.set_flows(VrfId::DEFAULT, vec![drops(5002)]).unwrap();
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5001");
    blocked(&g1, "99.0.0.1:5002");
    // The client outlives the service, so that nothing is withdrawn.
    drop(z);
    eventually("the end is known", || c.flush(None).is_err());
    assert!(tables().contains("inet frr_flowspec"));

    let keep = if slow() { 25 } else { 6 };
    let z = again(keep);
    let start = Instant::now();
    conf(&z.handle(), "pbr-map M seq 5\n match dst-port 5003\n match ip-protocol udp\n set nexthop 10.3.0.2\n set dscp ef\ninterface p1\n pbr-policy M");
    let (c, _ev) = bgp(&z.handle());
    z.handle().loaded(true);
    c.set_flows(VrfId::DEFAULT, vec![drops(5004)]).unwrap();
    // There was none of this kind.
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5003");
    blocked(&g1, "99.0.0.1:5002");
    assert!(start.elapsed() < Duration::from_secs(keep), "too slow to tell");
    // The old one goes in the end.
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5002");
    assert!(start.elapsed() >= Duration::from_secs(keep - 1));
    blocked(&g1, "99.0.0.1:5004");
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5003");
}

/// Send packets to `dst` all the time during `f`. None may get to `to`.
#[track_caller]
fn never_reaches<T>(to: &Ns, dst: &'static str, f: impl FnOnce() -> T) -> T {
    let rx = to.run(move || udp(dst, None));
    rx.set_nonblocking(true).unwrap();
    let tx = udp("10.1.0.2:0", None);
    let end = std::sync::atomic::AtomicBool::new(false);
    let (r, sent) = std::thread::scope(|s| {
        let t = s.spawn(|| {
            let mut n = 0;
            while !end.load(std::sync::atomic::Ordering::Relaxed) {
                n += tx.send_to(b"leak", dst).is_ok() as u32;
                std::thread::sleep(Duration::from_micros(200));
            }
            n
        });
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        std::thread::sleep(Duration::from_millis(50));
        end.store(true, std::sync::atomic::Ordering::Relaxed);
        (r.unwrap_or_else(|e| std::panic::resume_unwind(e)), t.join().unwrap())
    });
    assert!(sent > 100, "{sent} packets are not enough");
    let mut leaked = 0;
    while rx.recv_from(&mut [0; 16]).is_ok() {
        leaked += 1;
    }
    assert_eq!(leaked, 0, "of {sent} packets to {dst}");
    r
}

/// No packet slips through while filters are exchanged, however often. A route waits until the
/// kernel has the rules from before it, but not for ever if they never stop changing.
#[test]
fn filters_change_at_once() {
    if !isolate() || !have_nft() {
        return;
    }
    let (r, g1, _g2, _z, h) = two_ways();
    g1.run(|| ip("addr add 98.0.0.1/32 dev lo"));
    let drops = |port| FlowRule {
        ipv6: false,
        matches: vec![FlowMatch::DestinationPort(vec![(port, port)])],
        actions: FlowActions { rate_bytes: Some(0), ..Default::default() },
        interfaces: vec![],
    };
    let nft = || r.run(|| String::from_utf8(Command::new("nft").args(["list", "table", "inet", "frr_flowspec"]).output().unwrap().stdout).unwrap());
    let (c, _ev) = bgp(&h);
    // At another place, and among others, each time.
    let set = |n: u16| c.set_flows(VrfId::DEFAULT, (0..n % 4).map(|i| drops(6000 + n + i)).chain([drops(5001)]).chain((0..n % 3).map(|i| drops(7000 + n + i))).collect()).unwrap();
    set(0);
    eventually("the first filter", || nft().contains("5001"));
    never_reaches(&g1, "99.0.0.1:5001", || for n in 1..=20 {
        set(n);
        // The last rule.
        eventually("the next filter", || nft().contains(&format!(" {} ", if n % 3 > 0 { 7000 + n + n % 3 - 1 } else { 6000 + n + (n % 4).max(1) - 1 })) || n % 12 == 0);
    });
    // Chains that are not needed any more are not kept.
    set(0);
    eventually("one rule left", || nft().matches("chain ").count() == 3);

    let start = Instant::now();
    never_reaches(&g1, "98.0.0.1:5001", || {
        add(&*c, VrfId::DEFAULT, &["10.2.0.2"], &["98.0.0.1/32"]);
        for n in (1..=20).cycle() {
            set(n);
            if !r.run(|| ip("route show 98.0.0.1")).is_empty() {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "the route waits for ever");
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    reaches(None, "10.1.0.2:0", &g1, None, "98.0.0.1:5000");
}

/// After a restart no packet takes a route before the rules are there, the old routes go at
/// once, and the filters of Flowspec change over as a whole.
#[test]
fn rules_come_before_routes() {
    if !isolate() || !have_nft() {
        return;
    }
    let (r, g1, _g2, z, _) = two_ways();
    drop(z);
    g1.run(|| {
        ip("addr add 97.0.0.1/32 dev lo");
        ip("addr add 98.0.0.1/32 dev lo");
        ip("addr add 98.0.0.2/32 dev lo");
    });
    let opt = Options { wait: true, retain: true, ..Default::default() };
    let start = || {
        let opt = opt.clone();
        r.run(move || Zebra::start(opt).unwrap())
    };
    let nft = || r.run(|| String::from_utf8(Command::new("nft").args(["list", "ruleset"]).output().unwrap().stdout).unwrap());
    let route = |p: &'static str| r.run(move || ip(&format!("route show {p}")));
    let block = |port| format!("pbr-map M seq 5\n match dst-port {port}\n match ip-protocol udp\n set nexthop blackhole\n set dscp ef\ninterface p1\n pbr-policy M\n");
    let drops = |port| FlowRule {
        ipv6: false,
        matches: vec![FlowMatch::DestinationPort(vec![(port, port)])],
        actions: FlowActions { rate_bytes: Some(0), ..Default::default() },
        interfaces: vec![],
    };

    // To the other router.
    let away = || FlowRule { actions: FlowActions { redirect_to: Some("10.3.0.2".parse().unwrap()), ..Default::default() }, ..drops(5007) };

    // The first run lets 5001 pass and blocks 5002, 5004 and 5005.
    let z = start();
    conf(&z.handle(), &(block(5002) + "ip route 99.0.0.0/24 10.2.0.2"));
    std::thread::sleep(Duration::from_millis(300));
    assert!(route("99.0.0.0/24").is_empty(), "a route before the end of the configuration");
    z.handle().loaded(true);
    assert!(nft().contains("frr_pbr"));
    let (c, _ev) = bgp(&z.handle());
    c.set_flows(VrfId::DEFAULT, vec![drops(5004), drops(5005), away()]).unwrap();
    c.flows_complete().unwrap();
    add(&*c, VrfId::DEFAULT, &["10.2.0.2"], &["98.0.0.1/32", "98.0.0.2/32"]);
    reaches(None, "10.1.0.2:0", &g1, None, "98.0.0.1:5001");
    for d in ["99.0.0.1:5002", "98.0.0.1:5004", "98.0.0.1:5005"] {
        blocked(&g1, d);
    }
    drop(z);
    eventually("the end is known", || c.flush(None).is_err());

    // The second one blocks 5001, 5004 and 5006, and lets the others pass. 97.0.0.1 is new.
    let z = start();
    let h = z.handle();
    let c = never_reaches(&g1, "97.0.0.1:5001", || never_reaches(&g1, "98.0.0.1:5004", || never_reaches(&g1, "99.0.0.1:5007", || {
        conf(&h, &(block(5001) + "ip route 99.0.0.0/24 10.2.0.2\nip route 97.0.0.0/24 10.2.0.2"));
        std::thread::sleep(Duration::from_millis(100));
        assert!(route("97.0.0.0/24").is_empty() && !route("98.0.0.1").is_empty());
        h.loaded(false);
        assert!(nft().contains("5001") && !nft().contains("5002"));
        eventually("old routes gone", || route("98.0.0.1").is_empty() && route("98.0.0.2").is_empty());
        reaches(None, "10.1.0.2:0", &g1, None, "97.0.0.1:5002");
        reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5002");
        let (c, _ev) = bgp(&h);
        h.loaded(true);
        // As long as BGP has not said that these are all.
        std::thread::sleep(Duration::from_millis(1500));
        assert!(nft().contains("5005"));
        c
    })));
    never_reaches(&g1, "98.0.0.1:5004", || never_reaches(&g1, "98.0.0.1:5006", || never_reaches(&g1, "99.0.0.1:5007", || {
        c.set_flows(VrfId::DEFAULT, vec![drops(5004), drops(5006), away()]).unwrap();
        c.flows_complete().unwrap();
        add(&*c, VrfId::DEFAULT, &["10.2.0.2"], &["98.0.0.1/32"]);
        reaches(None, "10.1.0.2:0", &g1, None, "98.0.0.1:5005");
    })));
    assert!(route("98.0.0.2").is_empty());
    drop(z);
    eventually("the end is known", || c.flush(None).is_err());

    // Without BGP.
    let z = start();
    conf(&z.handle(), "ip route 99.0.0.0/24 10.2.0.2");
    z.handle().loaded(true);
    assert!(!nft().contains("frr_pbr"));
    eventually("no Flowspec any more", || !nft().contains("frr_"));
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5004");
}

/// A change of the rules leaves no gap between the old ones and the new ones.
#[test]
fn policy_routing_changes_at_once() {
    use module_api::kernel::Feature::{Filters, RulePorts};
    if !isolate() || !have_nft() {
        return;
    }
    let (_r, g1, _g2, _z, h) = two_ways();
    // With and without a packet filter.
    for (more, needs) in [("", RulePorts), (" set dscp ef\n", Filters)] {
        if !can(needs) {
            continue;
        }
        let rule = |seq| format!("pbr-map M seq {seq}\n match dst-port 5001\n match ip-protocol udp\n set nexthop blackhole\n{more}");
        conf(&h, &(rule(5) + "interface p1\n pbr-policy M"));
        eventually("rule", || h.run("show pbr map").unwrap().contains("installed for: p1"));
        // The filter takes a little longer.
        eventually("no way", || !arrives(&g1, "99.0.0.1:5001"));
        never_reaches(&g1, "99.0.0.1:5001", || for i in 0..10 {
            let mut s = zebra::config::Sections::default();
            let all = format!("no pbr-map M seq {}\n{}", 5 + i, rule(6 + i)).lines().filter_map(|l| s.command(l)).collect();
            assert!(h.configure(all).iter().all(|r| r.is_ok()));
            std::thread::sleep(Duration::from_millis(60));
        });
        conf(&h, "no pbr-map M seq 15");
        reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5001");
    }
}

/// Two routers find each other, as for BGP without configured addresses, and a
/// host configures itself.
#[test]
fn router_advertisements() {
    if !isolate() || !have_v6() || !can(module_api::kernel::Feature::ViaV6) {
        return;
    }
    let (b, host) = (Ns::new(), Ns::new());
    b.cable("a0", "b0");
    host.cable("a1", "eth0");
    host.run(|| std::fs::write("/proc/sys/net/ipv6/conf/eth0/accept_ra", "2").unwrap());
    let (_za, a) = start();
    conf(&a, "ipv6 forwarding\ninterface a1\n ipv6 address 2001:db8:1::1/64\n ipv6 nd ra-interval 5\n ipv6 nd mtu 1400\n ipv6 nd prefix 2001:db8:9::/64 1000 500\n no ipv6 nd suppress-ra");
    let (zb, hb) = run_there(&b, "ipv6 forwarding");
    let (ca, ea) = bgp(&a);
    let (cb, _eb) = bgp(&hb);
    let (i, ib) = (net_index("a0"), b.run(|| net_index("b0")));
    ca.set_advertise(i, true).unwrap();
    cb.set_advertise(ib, true).unwrap();
    let RibEvent::RouterNeighbor { addr, mac, .. } = event(&ea, "router", |e| matches!(e, RibEvent::RouterNeighbor { ifindex, up: true, .. } if *ifindex == i)) else { unreachable!() };
    assert!(b.run(|| ip("addr show b0")).contains(&addr.to_string()));
    assert!(mac.is_some());
    // Also for those who come later.
    let (ospf, eo) = client(&a, Proto::Ospf6);
    ospf.set_advertise(i, true).unwrap();
    event(&eo, "known router", |e| matches!(e, RibEvent::RouterNeighbor { up: true, .. }));
    // Routes through it.
    let mut r = RouteBatch::new(VrfId::DEFAULT);
    let x = r.attrs(RouteAttrs::new(NextHopGroup::new(vec![NextHop { ifindex: i, ..NextHop::gateway(addr.into()) }], false), 20));
    r.add(p("20.0.0.0/8"), x);
    ca.submit(r).unwrap();
    eventually("IPv4 route over IPv6", || ip("route show 20.0.0.0/8").contains(&format!("via inet6 {addr} dev a0")));

    eventually("host addresses", || {
        let t = host.run(|| ip("-6 addr show eth0"));
        t.contains("2001:db8:1:0:") && t.contains("2001:db8:9:0:")
    });
    let r = host.run(|| ip("-6 route"));
    assert!(r.contains("default via fe80:"), "{r}");
    assert_eq!(host.run(|| std::fs::read_to_string("/proc/sys/net/ipv6/conf/eth0/mtu").unwrap()).trim(), "1400");
    let c = a.run("show running-config").unwrap();
    assert!(c.contains(" no ipv6 nd suppress-ra\n ipv6 nd ra-interval 5\n ipv6 nd mtu 1400\n ipv6 nd prefix 2001:db8:9::/64 1000 500"), "{c}");

    let j: serde_json::Value = serde_json::from_str(&a.run("show ipv6 nd ra-interfaces json").unwrap()).unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&a.run("show ipv6 nd ra-interfaces vrf default json").unwrap()).unwrap(), j);
    assert_eq!(j["a0"]["routers"][0]["address"], addr.to_string(), "{j}");

    // It says goodbye.
    drop((cb, hb, zb));
    event(&ea, "router gone", |e| matches!(e, RibEvent::RouterNeighbor { up: false, .. }));
    conf(&a, "interface a1\n ipv6 nd suppress-ra");
    eventually("no default route any more", || !host.run(|| ip("-6 route")).contains("default"));
}

/// Accept one connection and collect the types and bodies of what arrives.
#[allow(clippy::type_complexity)]
fn receiver(l: &std::net::TcpListener) -> (std::net::TcpStream, std::sync::Arc<std::sync::Mutex<Vec<(u16, Vec<u8>)>>>) {
    use std::io::Read;
    let (s, _) = l.accept().unwrap();
    let got = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let (mut r, g) = (s.try_clone().unwrap(), got.clone());
    std::thread::spawn(move || loop {
        let mut h = [0; 4];
        if r.read_exact(&mut h).is_err() {
            return;
        }
        assert_eq!(h[..2], [1, 1]);
        let mut m = vec![0; u16::from_be_bytes([h[2], h[3]]) as usize - 4];
        r.read_exact(&mut m).unwrap();
        assert_eq!(u32::from_ne_bytes(m[..4].try_into().unwrap()) as usize, m.len());
        g.lock().unwrap().push((u16::from_ne_bytes([m[4], m[5]]), m[16..].to_vec()));
    });
    (s, got)
}

/// The forwarding table goes to a receiver, all of it again when it reconnects.
#[test]
fn forwarding_plane_export() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface d0\n type veth peer d1\n ip address 10.0.0.1/24\ninterface d1");
    eventually("link", || ip("addr show d0").contains("10.0.0.1/24"));
    let (c, _e) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.0.2", "10.0.0.3"], &["20.0.0.0/24", "20.0.1.0/24"]);
    eventually("routes", || ip("route").contains("20.0.1.0/24"));

    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // A receiver sees the end of a process.
    router::stay(true);
    conf(&h, &format!("fpm address 127.0.0.1 port {}", l.local_addr().unwrap().port()));
    // Prefixes in the order they came.
    let routes = |v: &[(u16, Vec<u8>)], ty: u16| v.iter().filter(|m| m.0 == ty && m.1[1] == 24).map(|m| {
        let mut a = &m.1[12..];
        while a[2] != 1 {
            a = &a[(a[0] as usize + 3) & !3..];
        }
        [a[4], a[5], a[6]]
    }).collect::<std::collections::BTreeSet<_>>();
    let (s, got) = receiver(&l);
    let both = [[20, 0, 0], [20, 0, 1]].into();
    eventually("all routes", || routes(&got.lock().unwrap(), libc::RTM_NEWROUTE) == both);
    let first = got.lock().unwrap().iter().map(|m| m.0).collect::<Vec<_>>();
    // Two next hops and their group, before any route.
    if have_objects() { assert_eq!(first[..3], [104; 3]) } else { assert!(first.starts_with(&[libc::RTM_NEWROUTE])) }

    // Changes.
    add(&*c, VrfId::DEFAULT, &["10.0.0.3"], &["20.0.2.0/24"]);
    let mut b = RouteBatch::new(VrfId::DEFAULT);
    b.withdraw(p("20.0.0.0/24"));
    c.submit(b).unwrap();
    eventually("changes", || {
        let v = got.lock().unwrap();
        routes(&v, libc::RTM_NEWROUTE).contains(&[20, 0, 2]) && routes(&v, libc::RTM_DELROUTE).contains(&[20, 0, 0])
    });
    let j: serde_json::Value = serde_json::from_str(&h.run("show fpm status json").unwrap()).unwrap();
    assert_eq!((&j["connected"], &j["connections"]), (&true.into(), &1.into()), "{j}");

    // Lost and back.
    s.shutdown(std::net::Shutdown::Both).unwrap();
    let (_s, got) = receiver(&l);
    let all = |got: &std::sync::Mutex<Vec<_>>| eventually("all routes again", || routes(&got.lock().unwrap(), libc::RTM_NEWROUTE) == [[20, 0, 1], [20, 0, 2]].into());
    all(&got);
    if router::handing_over() {
        h.replace().unwrap();
        all(&receiver(&l).1);
    }
    router::stay(false);

    assert!(h.run("show running-config").unwrap().contains("fpm address 127.0.0.1 port "));
    conf(&h, "no fpm address");
    assert!(h.run("show fpm status").unwrap().contains("not configured"));
}

/// Everything that has a JSON form is valid JSON and says what the text says.
#[test]
fn json_output() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface d0\n type veth peer d1\n description a \"quoted\" one\n ip address 10.0.0.1/24\ninterface d1\nip route 30.0.0.0/8 blackhole\n\
        nexthop-group G\n nexthop 10.0.0.2\npbr-map M seq 5\n match dst-ip 40.0.0.0/8\n set nexthop-group G\ninterface d0\n pbr-policy M\n\
        segment-routing\n srv6\n  locators\n   locator L\n    prefix fc00:1::/32 block-len 24 node-len 8");
    eventually("link", || ip("addr show d0").contains("10.0.0.1/24"));
    let (c, _e) = bgp(&h);
    // One through another, and one that is not reachable.
    add(&*c, VrfId::DEFAULT, &["10.0.0.2"], &["20.0.0.0/24"]);
    add(&*c, VrfId::DEFAULT, &["20.0.0.9"], &["21.0.0.0/24"]);
    add(&*c, VrfId::DEFAULT, &["10.0.0.2"], &["30.0.0.0/8"]);
    eventually("routes", || ip("route").contains("21.0.0.0/24"));

    let get = |cmd: &str| -> serde_json::Value {
        // Routes come as a view that is written elsewhere.
        let mut v = vec![];
        match h.command(cmd) {
            zebra::server::Reply::Text(t) => v = t.unwrap().into_bytes(),
            zebra::server::Reply::Routes(r) => zebra::cli::write_routes(&mut v, r).unwrap(),
        }
        serde_json::from_slice(&v).unwrap_or_else(|e| panic!("{cmd}: {e}: {}", String::from_utf8_lossy(&v)))
    };
    let r = get("show ip route json");
    let one = &r["20.0.0.0/24"][0];
    assert_eq!((&one["protocol"], &one["installed"], &one["vrfName"], &one["prefixLen"], &one["table"]), (&"bgp".into(), &true.into(), &"default".into(), &24.into(), &254.into()), "{one}");
    assert_eq!(one["nexthops"][0]["ip"], "10.0.0.2");
    let hops = &r["21.0.0.0/24"][0]["nexthops"];
    assert_eq!((&hops[0]["recursive"], &hops[1]["ip"], &hops[1]["interfaceName"], &hops[1]["fib"]), (&true.into(), &"10.0.0.2".into(), &"d0".into(), &true.into()), "{hops}");
    // The static route wins.
    let two = r["30.0.0.0/8"].as_array().unwrap();
    assert_eq!((two.len(), &two[0]["protocol"], &two[0]["nexthops"][0]["blackhole"]), (2, &"static".into(), &true.into()), "{two:?}");
    assert!(two[1].get("installed").is_none() && two[1]["nexthops"][0].get("fib").is_none(), "{two:?}");
    assert_eq!(get("show ip route 20.0.0.7 json").as_object().unwrap().len(), 1);
    assert_eq!(get("show ip route ospf json").as_object().unwrap().len(), 0);
    assert_eq!(get("show ipv6 route vrf default ospf json").as_object().unwrap().len(), 0);
    assert_eq!(get("show ip route summary json")["routesTotalFib"], 4);

    assert_eq!((&one["distance"], &one["uptime"].as_str().unwrap()[..7]), (&20.into(), "00:00:0"), "{one}");
    let brief = get("show ip route json brief");
    assert!(brief["20.0.0.0/24"][0].get("nexthops").is_none(), "{brief}");
    let route = |w: &str| {
        let mut v = vec![];
        let zebra::server::Reply::Routes(r) = h.command(&format!("show ip route {w}")) else { panic!("not routes") };
        zebra::cli::write_routes(&mut v, r).unwrap();
        String::from_utf8(v).unwrap()
    };
    let text = route("21.0.0.0/24");
    for x in ["  Known via \"bgp\", distance 20, metric 0, best\n", "  Last update 00:00:0"] {
        assert!(text.contains(x), "{x} in {text}");
    }
    assert!(route("").lines().any(|l| l.starts_with("B>* 20.0.0.0/24 [20/0] via 10.0.0.2, d0, ") && l.contains("00:00:0")), "{}", route(""));
    // The object that the kernel has, and who uses it.
    if let Some(id) = one["installedNexthopGroupId"].as_u64() {
        let hop = h.run(&format!("show nexthop-group rib {id}")).unwrap();
        assert!(hop.contains(&format!("ID: {id} ")) && hop.contains("Valid, Installed") && hop.contains("10.0.0.2"), "{hop}");
    }

    let i = get("show interface d0 json");
    let d0 = &i["d0"];
    assert_eq!((&d0["interfaceType"], &d0["type"], &d0["linkDowns"], &d0["parentInterface"]), (&"VETH".into(), &"Ethernet".into(), &0.into(), &"d1".into()), "{i}");
    assert_eq!(get("show interface brief json")["d0"]["addresses"][0], "10.0.0.1/24");
    assert_eq!((&i["d0"]["description"], &i["d0"]["operationalStatus"], i["d0"]["ipAddresses"].as_array().unwrap().iter().any(|a| a["address"] == "10.0.0.1/24")), (&"a \"quoted\" one".into(), &"up".into(), true), "{i}");
    assert_eq!(get("show vrf json")["default"]["table"], 254);
    assert!(get("show nexthop-group json").as_object().unwrap().values().any(|g| g["nexthops"][0]["interfaceName"] == "d0"));
    let rule = &get("show pbr map json")[0]["policies"][0];
    assert_eq!((&rule["interfaces"][0], &rule["matchDst"], &rule["nexthopGroup"]["name"], &rule["installedReason"]), (&"d0".into(), &"40.0.0.0/8".into(), &"G".into(), &"Valid".into()), "{rule}");
    let pbr = h.run("show pbr rule").unwrap();
    assert!(pbr.contains("304       IPv4  d0              10000   dst 40.0.0.0/8\n"), "{pbr}");
    let g = &get("show pbr nexthop-groups json")[0];
    assert_eq!((&g["name"], &g["nexthops"][0]["valid"]), (&"G".into(), &true.into()), "{g}");
    assert_eq!(get("show segment-routing srv6 locator json")["locators"][0]["nodeBitsLength"], 8);
    for cmd in [
        "interface", "interface brief", "zebra", "mpls table", "label-table", "fpm status", "ipv6 nd ra-interfaces", "evpn", "evpn vni", "evpn mac vni all",
        "evpn mac vni 7", "evpn arp-cache vni all", "evpn es", "segment-routing srv6 sid", "pbr interface",
    ] {
        get(&format!("show {cmd} json"));
    }
}

/// A protocol process crashes and comes back, and so does the RIB.
#[test]
fn processes_come_and_go() {
    if !isolate() {
        return;
    }
    let (z, h) = start();
    conf(&h, TWO_LINKS);
    let path = h.serve();
    let remote = || {
        let (tx, rx) = channel();
        (ipc::connect(&path, Proto::Bgp, Box::new(move |e| drop(tx.send(e)))).unwrap(), rx)
    };
    // This one really is another process, so that it can be killed.
    let mut child = Command::new(std::env::current_exe().unwrap()).args(["--exact", "crashing_client", "--include-ignored"]).env("RIB_SOCKET", &path).spawn().unwrap();
    let mut watch = wire::dial(&path, wire::WATCH).unwrap();
    eventually("routes", || ip("route").contains("20.0.1.0/24"));
    child.kill().unwrap();
    child.wait().unwrap();
    // Back at once: what was there stays until all has been submitted again.
    let (c, _e) = remote();
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/24"]);
    wait();
    assert!(ip("route").contains("20.0.1.0/24"));
    c.sweep().unwrap();
    eventually("old route swept", || !ip("route").contains("20.0.1.0/24"));
    assert!(ip("route").contains("20.0.0.0/24"));
    // A regular end takes the routes away at once.
    drop(c);
    eventually("withdrawn", || !ip("route").contains("20.0.0.0/24"));

    // The RIB ends.
    let (c, e) = remote();
    h.close();
    drop(z);
    event(&e, "end", |e| *e == RibEvent::Closed);
    assert!(e.recv_timeout(Duration::from_secs(5)).is_err());
    assert_eq!(c.sweep(), Err(RibClosed));
    assert_eq!(std::io::Read::read(&mut watch, &mut [0]).unwrap(), 0);
}

/// The other tests, while one process after the other takes over: see [`router`].
#[test]
fn successors_go_on() {
    if router::handing_over() {
        return;
    }
    // A RIB does not hand over before a restart is complete.
    let without = ["graceful_restart", "filters_and_restart", "restart_ends", "objects_and_restart", "rules_come_before"].iter().flat_map(|n| ["--skip", *n]);
    let o = Command::new(std::env::current_exe().unwrap()).args(without).env("ZEBRA_TEST_HANDOVER", "1").output().unwrap();
    assert!(o.status.success(), "{}: {}{}", o.status, String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

/// Not a test: see [`processes_come_and_go`].
#[test]
#[ignore]
fn crashing_client() {
    let Some(path) = std::env::var_os("RIB_SOCKET") else { return };
    let c = ipc::connect(path.as_ref(), Proto::Bgp, Box::new(|_| {})).unwrap();
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/24", "20.0.1.0/24"]);
    std::thread::sleep(Duration::from_secs(60));
}

/// The interface of a VRRP backup stays down whoever ends, until told otherwise.
#[test]
fn protodown_outlives_its_owner() {
    if !isolate() || !have("macvlan", ip_ok("link add probe0 type veth peer probe1") && ip_ok("link add link probe0 name probe2 type macvlan mode bridge")) {
        return;
    }
    ip("link set probe0 up");
    ip("link set probe2 up");
    let i = net_index("probe2");
    // Older kernels do not know this state, and the interface is shut down instead.
    let down = || {
        let l = ip("-d link show probe2");
        l.contains("protodown on") || !l.contains("protodown") && !l.contains(",UP") && !l.contains("<UP")
    };
    let (z, h) = start();
    let (c, _e) = client(&h, Proto::Vrrp);
    let (b, _eb) = client(&h, Proto::Bfd);
    b.set_advertise(i, true).unwrap();
    c.set_protodown(i, true).unwrap();
    eventually("down", down);
    drop((b, c));
    wait();
    assert!(down());
    let (c, _e) = client(&h, Proto::Vrrp);
    c.sweep().unwrap();
    drop((c, z, h));
    wait();
    assert!(down());
    let (_z, h) = start();
    let (c, _e) = client(&h, Proto::Vrrp);
    c.set_protodown(i, false).unwrap();
    eventually("up", || !down());
}

/// As with `set table` in a route map of BGP.
#[test]
fn routes_in_other_tables() {
    if !isolate() {
        return;
    }
    let (z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, _e) = client(&h, Proto::Bgp);
    let set = |table: u32, on: bool| {
        let mut b = RouteBatch::new(VrfId::table(table));
        if on {
            let n = NextHop { vrf: Some(VrfId::DEFAULT), ..NextHop::gateway("10.0.1.2".parse().unwrap()) };
            let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![n], true), 20));
            b.add(p("20.0.0.0/8"), a);
        } else {
            b.withdraw(p("20.0.0.0/8"));
        }
        c.submit(b).unwrap();
    };
    // Without a route there may be no such table, which is an error.
    let shown = |t: u32| {
        let o = Command::new("ip").args(["route", "show", "table", &t.to_string(), "20.0.0.0/8"]).output().unwrap();
        String::from_utf8(o.stdout).unwrap()
    };
    set(77, true);
    set(254, true);
    eventually("in table 77", || shown(77).contains("via 10.0.1.2 dev a0"));
    eventually("in the main table", || shown(254).contains("via 10.0.1.2 dev a0"));
    assert!(h.run("show ip route table 77").unwrap().contains("20.0.0.0/8"));
    assert!(h.run("show ip route table 78").is_err());
    set(254, false);
    eventually("only in table 77", || shown(254).is_empty() && !shown(77).is_empty());
    // Someone else deletes it.
    ip("route del table 77 20.0.0.0/8");
    eventually("put back", || shown(77).contains("via"));
    conf(&h, "interface a0\n shutdown");
    eventually("without its next hop", || shown(77).is_empty());
    conf(&h, "interface a0\n no shutdown");
    eventually("again", || shown(77).contains("via"));
    drop(c);
    eventually("gone with the client", || shown(77).is_empty());
    drop(z);
}

#[test]
fn routes_with_an_mtu() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, _e) = client(&h, Proto::Nhrp);
    let set = |mtu: Option<u32>| {
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let a = b.attrs(RouteAttrs { mtu, ..RouteAttrs::new(NextHopGroup::gateway("10.0.1.2".parse().unwrap()), 10) });
        b.add(p("20.0.0.0/8"), a);
        c.submit(b).unwrap();
    };
    let shown = || ip("route show 20.0.0.0/8");
    set(Some(1400));
    eventually("MTU", || shown().contains("mtu 1400"));
    assert!(h.run("show ip route 20.0.0.0/8").unwrap().contains(" mtu 1400 "));
    set(Some(1300));
    eventually("another MTU", || shown().contains("mtu 1300"));
    // Must not spread to others with the same next hop.
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["30.0.0.0/8"]);
    eventually("other route", || ip("route show 30.0.0.0/8").contains("via"));
    assert!(!ip("route show 30.0.0.0/8").contains("mtu"));
    if have_v6() {
        conf(&h, "interface a0\n ipv6 address 2001:db8::1/64");
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway("2001:db8::2".parse().unwrap()), 10).mtu(1350));
        b.add(p("2a00::/16"), a);
        c.submit(b).unwrap();
        eventually("IPv6 MTU", || ip("-6 route show 2a00::/16").contains("mtu 1350"));
    }
    set(None);
    eventually("no MTU", || shown().contains("via") && !shown().contains("mtu"));
}

/// Labels from LDP do no harm on a kernel without MPLS.
#[test]
fn labels_without_kernel_support() {
    if !isolate() || std::path::Path::new("/proc/sys/net/mpls").exists() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (o, _eo) = client(&h, Proto::Ospf);
    add(&*o, VrfId::DEFAULT, &["10.0.1.2"], &["3.3.3.3/32"]);
    eventually("route", || ip("route").contains("3.3.3.3"));
    let (l, el) = client(&h, Proto::Ldp);
    l.set_fec(p("3.3.3.3/32"), vec![FecLabel { gateway: "10.0.1.2".parse().unwrap(), ifindex: 0, label: 100 }]).unwrap();
    l.set_label(200, Some(LabelAction::PopToVrf(VrfId::DEFAULT))).unwrap();
    event(&el, "refusal", |e| matches!(e, RibEvent::LabelFailed { label: 200, .. }));
    wait();
    assert!(ip("route").contains("3.3.3.3"));
}

#[test]
fn static_route_options() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let route = |x: &str| ip(&format!("route show {x}"));
    conf(&h, "ip route 20.0.0.0 255.0.0.0 10.0.1.2\nip route 21.0.0.0/8 reject\nip route 22.0.0.0/8 blackhole\n\
              ip route 23.0.0.0/8 10.0.1.2 table 77\nip route 24.0.0.0/8 10.0.1.2 weight 3000\nip route 24.0.0.0/8 10.0.2.2 weight 1000\n\
              ip route 25.0.0.0/8 10.0.1.2 metric 50\nip route 25.0.0.0/8 10.0.2.2 metric 20");
    eventually("mask", || route("20.0.0.0/8").contains("via 10.0.1.2 dev a0"));
    eventually("reject", || route("21.0.0.0/8").starts_with("unreachable"));
    eventually("blackhole", || route("22.0.0.0/8").starts_with("blackhole"));
    eventually("table", || ip("route show table 77").contains("23.0.0.0/8") && route("23.0.0.0/8").is_empty());
    eventually("weights", || route("24.0.0.0/8").contains("weight 255") && route("24.0.0.0/8").contains("weight 85"));
    eventually("lower metric", || route("25.0.0.0/8").contains("via 10.0.2.2"));
    ip("link set b0 down");
    eventually("higher metric", || route("25.0.0.0/8").contains("via 10.0.1.2"));
    // Nothing has been changed by the comparison with the kernel.
    h.run("resync").unwrap();
    wait();
    assert!(route("21.0.0.0/8").starts_with("unreachable"));
    ip("route del 21.0.0.0/8");
    eventually("put back", || route("21.0.0.0/8").starts_with("unreachable"));
    let c = h.run("show running-config").unwrap();
    for l in ["ip route 21.0.0.0/8 reject", "ip route 23.0.0.0/8 10.0.1.2 table 77", "ip route 24.0.0.0/8 10.0.1.2 weight 3000", "ip route 25.0.0.0/8 10.0.1.2 metric 50"] {
        assert!(c.lines().any(|x| x == l), "{l}\n{c}");
    }
    let s = h.run("show static routes").unwrap();
    assert!(s.contains("10.0.2.2 metric 20 (inactive)") || s.contains("10.0.2.2 metric 20 (active)"), "{s}");
    conf(&h, "no ip route 23.0.0.0/8 10.0.1.2 table 77\nno ip route 21.0.0.0/8 reject\nno ip route 25.0.0.0/8 10.0.1.2");
    eventually("removed", || ip("route show table 77").is_empty() && route("21.0.0.0/8").is_empty() && route("25.0.0.0/8").is_empty());
    assert!(h.run("ip route 1.0.0.0/8 10.0.1.2 nonsense more").is_err());
}

#[test]
fn static_routes_with_bfd() {
    use bfd_api::{mock::MockBfd, SessionState::*};
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    let bfd = MockBfd::new();
    h.set_bfd(Some(std::sync::Arc::new(bfd.clone())));
    conf(&h, TWO_LINKS);
    conf(&h, "ip route 20.0.0.0/8 10.0.1.2 bfd profile fast\nip route 20.0.0.0/8 10.0.2.2 200\n\
              ip route 9.9.9.9/32 10.0.2.2\nip route 21.0.0.0/8 9.9.9.9 bfd multi-hop source 10.0.2.1");
    let route = |x: &str| ip(&format!("route show {x}"));
    let via = |x: &str, gw: &str| route(x).contains(&format!("via {gw} "));
    eventually("backup until BFD is up", || via("20.0.0.0/8", "10.0.2.2"));
    eventually("sessions", || bfd.sessions().len() == 2);
    let s = bfd.sessions();
    let one = s.iter().find(|s| !s.0.multihop).unwrap();
    assert_eq!((one.0.peer, one.1.profile.as_deref()), ("10.0.1.2".parse().unwrap(), Some("fast")));
    let far = s.iter().find(|s| s.0.multihop).unwrap();
    assert_eq!((far.0.peer, far.0.local), ("9.9.9.9".parse().unwrap(), Some("10.0.2.1".parse().unwrap())));
    let (a, b) = (one.0.peer, far.0.peer);
    bfd.set(a, Up);
    bfd.set(b, Up);
    eventually("up", || via("20.0.0.0/8", "10.0.1.2") && !route("21.0.0.0/8").is_empty());
    // Switching the session off says nothing about the path.
    bfd.set(a, AdminDown);
    wait();
    assert!(via("20.0.0.0/8", "10.0.1.2"));
    bfd.set(a, Up);
    bfd.set(a, Down);
    eventually("down", || via("20.0.0.0/8", "10.0.2.2"));
    assert!(h.run("show bfd static route").unwrap().contains("peer 10.0.1.2 (status: down) route not in use"));
    bfd.set(a, Up);
    eventually("up again", || via("20.0.0.0/8", "10.0.1.2"));

    // BFD crashes and comes back: routes stay for as long as sessions may need.
    h.set_bfd(None);
    wait();
    assert!(via("20.0.0.0/8", "10.0.1.2") && !route("21.0.0.0/8").is_empty());
    let new = MockBfd::new();
    h.set_bfd(Some(std::sync::Arc::new(new.clone())));
    eventually("sessions again", || new.sessions().len() == 2);
    new.set(a, Up);
    wait();
    assert!(via("20.0.0.0/8", "10.0.1.2") && !route("21.0.0.0/8").is_empty());
    eventually("the other one has not come up", || route("21.0.0.0/8").is_empty());
    assert!(via("20.0.0.0/8", "10.0.1.2"));
    conf(&h, "no ip route 20.0.0.0/8 10.0.1.2");
    eventually("deregistered", || new.sessions().len() == 1);
}

fn filters(text: &str) -> filter::Filters {
    let (f, r) = filter::Filters::parse(&module_api::config::parse(text));
    assert!(r.iter().all(|r| r.is_ok()), "{r:?}");
    f
}

#[test]
fn route_maps_to_the_kernel() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    ip("addr add 10.9.9.9/32 dev lo");
    let (c, rx) = bgp(&h);
    c.track_nexthop(VrfId::DEFAULT, "9.9.9.9".parse().unwrap()).unwrap();
    add(&*c, VrfId::DEFAULT, &["10.0.1.2", "10.0.2.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    let route = |x: &str| ip(&format!("route show {x}"));
    let both = |x: &str| route(x).contains("dev a0") && route(x).contains("dev b0");
    eventually("without maps", || both("20.0.0.0/8") && both("30.0.0.0/8"));

    // A map that does not exist denies.
    conf(&h, "ip protocol bgp route-map M");
    eventually("denied", || route("20.0.0.0/8").is_empty() && route("30.0.0.0/8").is_empty());
    assert!(h.run("show ip route 20.0.0.0/8").unwrap().contains("denied by route map"));
    h.set_filters(filters("ip prefix-list L seq 5 permit 20.0.0.0/8\nroute-map M permit 10\n match ip address prefix-list L\n match interface b0\n set src 10.9.9.9"));
    eventually("one next hop, with a source", || route("20.0.0.0/8").contains("dev b0") && !both("20.0.0.0/8") && route("20.0.0.0/8").contains("src 10.9.9.9"));
    assert!(route("30.0.0.0/8").is_empty());
    // New routes as well.
    add(&*c, VrfId::DEFAULT, &["10.0.2.2"], &["20.0.0.0/8"]);
    add(&*c, VrfId::DEFAULT, &["10.0.2.2"], &["31.0.0.0/8"]);
    wait();
    assert!(route("20.0.0.0/8").contains("src 10.9.9.9") && route("31.0.0.0/8").is_empty());
    rename("b0", "c0");
    eventually("the interface has another name", || route("20.0.0.0/8").is_empty());
    conf(&h, "no ip protocol bgp route-map M");
    eventually("no map", || !route("20.0.0.0/8").is_empty() && !route("31.0.0.0/8").is_empty() && !route("20.0.0.0/8").contains("src"));

    // Next hops that the protocol follows.
    let reachable = |want: bool| {
        let end = Instant::now() + Duration::from_secs(10);
        while let Ok(e) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if matches!(&e, RibEvent::NextHop(s) if s.reachable == want) {
                return;
            }
        }
        panic!("not {want}");
    };
    conf(&h, "ip route 9.0.0.0/8 10.0.1.2");
    reachable(true);
    conf(&h, "ip nht bgp route-map N");
    reachable(false);
    assert!(h.run("show ip nht").unwrap().contains("bgp(filtered)"));
    h.set_filters(filters("route-map N permit 10\n match source-protocol static"));
    reachable(true);
    conf(&h, "no ip route 9.0.0.0/8\nip route 0.0.0.0/0 10.0.1.2");
    wait();
    while rx.try_recv().is_ok() {}
    conf(&h, "no ip nht resolve-via-default");
    reachable(false);
    conf(&h, "ip nht resolve-via-default");
    reachable(true);
    assert!(h.run("show running-config").unwrap().contains("\nip nht bgp route-map N\n"));
}

/// One map takes the place of another in one batch: what both deny never gets to the kernel,
/// and what both permit stays.
#[test]
fn route_maps_change_places() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let map = |n: &str| filters(&format!("ip prefix-list {n} seq 5 permit 20.0.0.0/8\nroute-map {n} permit 10\n match ip address prefix-list {n}"));
    let all = |f: Option<filter::Filters>, l: &[&str]| assert!(h.configure_with(f, l.iter().map(|l| l.to_string()).collect()).iter().all(|r| r.is_ok()));
    all(Some(map("A")), &["ip protocol bgp route-map A", "ip protocol static route-map A"]);
    let (c, _rx) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8", "30.0.0.0/8"]);
    let there = |x: &str| !ip(&format!("route show {x}")).is_empty();
    eventually("the first map", || there("20.0.0.0/8"));

    let mut m = Command::new("ip").args(["monitor", "route"]).stdout(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    for (new, old) in [("B", "A"), ("A", "B"), ("B", "A")] {
        // The old one is gone as well, and there is a new route for it to deny.
        let change = [format!("ip route 31.0.0.0/8 10.0.1.2 {}", if new == "B" { 5 } else { 6 }), format!("no ip protocol bgp route-map {old}"), format!("no ip protocol static route-map {old}"), format!("ip protocol bgp route-map {new}"), format!("ip protocol static route-map {new}")];
        all(Some(map(new)), &change.each_ref().map(|s| s.as_str()));
    }
    ip("route add 40.0.0.0/8 dev a0");
    std::thread::sleep(Duration::from_millis(500));
    m.kill().unwrap();
    let mut seen = String::new();
    std::io::Read::read_to_string(&mut m.stdout.take().unwrap(), &mut seen).unwrap();
    m.wait().unwrap();
    assert!(seen.contains("40.0.0.0/8"), "{seen}");
    for x in ["20.0.0.0/8", "30.0.0.0/8", "31.0.0.0/8"] {
        assert!(!seen.contains(x), "{x} in\n{seen}");
    }
    assert!(there("20.0.0.0/8") && !there("30.0.0.0/8") && !there("31.0.0.0/8"));
}

#[test]
fn router_ids_and_interfaces() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { vrfs: true, interfaces: true, ..Default::default() }).unwrap();
    conf(&h, TWO_LINKS);
    let id = |want: &str| {
        event(&rx, want, |e| matches!(e, RibEvent::Vrf(v) if v.id == VrfId::DEFAULT && v.router_id == Some(want.parse().unwrap())));
    };
    id("10.0.2.1");
    conf(&h, "router-id 1.1.1.1");
    id("1.1.1.1");
    assert_eq!(h.run("show router-id").unwrap(), "router-id 1.1.1.1 vrf default (configured)\n");
    conf(&h, "no router-id");
    id("10.0.2.1");
    conf(&h, "interface a0\n bandwidth 400\n multicast disable\n ip address 10.7.0.1 peer 10.7.0.2/32 label a0:x");
    event(&rx, "speed", |e| matches!(e, RibEvent::Interface(i) if i.name == "a0" && i.speed == Some(400) && !i.multicast));
    let a = ip("-o addr show dev a0");
    assert!(a.contains("inet 10.7.0.1 peer 10.7.0.2/32") && a.contains("a0:x"), "{a}");
    assert!(!ip("link show a0").contains("MULTICAST"));
    let r = h.run("show running-config").unwrap();
    assert!(r.contains(" ip address 10.7.0.1 peer 10.7.0.2/32 label a0:x\n bandwidth 400\n multicast disable\n"), "{r}");
    conf(&h, "interface a0\n no ip address 10.7.0.1 peer 10.7.0.2/32\n multicast enable");
    eventually("undone", || !ip("addr show dev a0").contains("10.7.0.1") && ip("link show a0").contains("MULTICAST"));
    if have_vrf() {
        conf(&h, "vrf RED\n table 5\n router-id 2.2.2.2");
        event(&rx, "VRF", |e| matches!(e, RibEvent::Vrf(v) if v.name == "RED" && v.router_id == Some([2, 2, 2, 2].into())));
        assert!(h.run("show running-config").unwrap().contains("vrf RED\n table 5\n ip router-id 2.2.2.2\n"));
        assert!(h.run("show interface vrf RED brief").unwrap().contains("RED"));
    }
}

#[test]
fn routes_from_other_tables() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    ip("route add 20.0.0.0/8 via 10.0.1.2 table 100");
    ip("route add 21.0.0.0/8 via 10.0.1.2 table 100");
    let main = |x: &str| ip(&format!("route show {x}"));
    conf(&h, "ip import-table 100");
    eventually("imported", || main("20.0.0.0/8").contains("via 10.0.1.2") && !main("21.0.0.0/8").is_empty());
    // Without a number they are those of all such tables.
    let t = h.run("show ip route table").unwrap();
    assert!(t.contains("t>* 20.0.0.0/8 [15/0]") && !t.contains("C>*"), "{t}");
    assert!(h.run("show ip route 20.0.0.0/8").unwrap().contains("t>* 20.0.0.0/8 [15/0]"));
    ip("route add 22.0.0.0/8 via 10.0.2.2 table 100");
    ip("route del 21.0.0.0/8 table 100");
    eventually("follows", || !main("22.0.0.0/8").is_empty() && main("21.0.0.0/8").is_empty());
    // The kernel removes them without notice.
    ip("link set b0 down");
    eventually("gone with the link", || main("22.0.0.0/8").is_empty());
    wait();
    assert!(!main("20.0.0.0/8").is_empty());
    h.set_filters(filters("ip prefix-list L seq 5 permit 23.0.0.0/8\nroute-map M permit 10\n match ip address prefix-list L"));
    conf(&h, "ip import-table 100 distance 30 route-map M");
    eventually("filtered", || main("20.0.0.0/8").is_empty());
    ip("route add 23.0.0.0/8 via 10.0.1.2 table 100");
    eventually("permitted", || !main("23.0.0.0/8").is_empty());
    conf(&h, "no ip import-table 100");
    eventually("over", || main("23.0.0.0/8").is_empty());
    assert!(ip("route show table 100").contains("23.0.0.0/8"));
}

/// Routes that only serve to find where multicast packets come from.
#[test]
fn multicast_routes_from_other_tables() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    ip("route add 20.0.0.0/8 via 10.0.1.2 table 100");
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { multicast_table: true, ..Default::default() }).unwrap();
    event(&rx, "nothing there", |e| matches!(e, RibEvent::MulticastTable([false, false])));
    c.track_nexthop(VrfId::MULTICAST, "20.0.0.1".parse().unwrap()).unwrap();
    let hop = |what: &str, f: &dyn Fn(&NextHopStatus) -> bool| {
        event(&rx, what, |e| matches!(e, RibEvent::NextHop(s) if s.vrf == VrfId::MULTICAST && f(s)));
    };
    hop("no route", &|s| !s.reachable);
    conf(&h, "ip import-table 100 mrib distance 30");
    event(&rx, "routes", |e| matches!(e, RibEvent::MulticastTable([true, false])));
    let b0 = net_index("b0");
    hop("a route", &|s| s.reachable && s.distance == 30 && s.prefix == Some(p("20.0.0.0/8")) && s.ifindexes != [b0]);
    // Not for other packets, whatever changes.
    wait();
    assert_eq!(ip("route show 20.0.0.0/8"), "");
    let t = h.run("show ip route mrib").unwrap();
    assert!(t.contains("t>* 20.0.0.0/8 [30/0] via 10.0.1.2, a0"), "{t}");
    // Whatever the order of the words.
    assert_eq!(h.run("show ip route vrf default mrib"), Ok(t.clone()));
    assert_eq!(h.run("show ip route mrib vrf default"), Ok(t.clone()));
    assert!(h.run("show ip route mrib table 100").is_err());
    // Both at once.
    conf(&h, "ip import-table 100");
    eventually("for all packets", || ip("route show 20.0.0.0/8").contains("10.0.1.2"));
    let c = h.run("show running-config").unwrap();
    assert!(c.contains("ip import-table 100\nip import-table 100 mrib distance 30\n"), "{c}");
    ip("route replace 20.0.0.0/8 via 10.0.2.2 table 100");
    hop("another way", &|s| s.ifindexes == [b0]);
    conf(&h, "no ip import-table 100 mrib");
    event(&rx, "gone", |e| matches!(e, RibEvent::MulticastTable([false, false])));
    eventually("the other one stays", || ip("route show 20.0.0.0/8").contains("10.0.2.2"));
}

#[test]
fn routes_by_source_address() {
    if !isolate() || !have_v6() {
        return;
    }
    let subtrees = ip_ok("-6 route add 2001:db8:f::/48 from 2001:db8:e::/48 dev lo");
    if !have("IPv6 routes by source address", subtrees) {
        return;
    }
    ip("-6 route del 2001:db8:f::/48 from 2001:db8:e::/48 dev lo");
    let (z, h) = start();
    conf(&h, "interface a0\n type veth peer a1\n ipv6 address 2001:db8:1::1/64\ninterface b0\n type veth peer b1\n ipv6 address 2001:db8:2::1/64\ninterface a1\n no shutdown\ninterface b1\n no shutdown");
    let table = || ip("-6 route show table all");
    conf(&h, "ipv6 route 2001:db8:9::/48 2001:db8:1::2\nipv6 route 2001:db8:9::/48 from 2001:db8:a::/48 2001:db8:2::2\n\
              ipv6 route ::/0 from 2001:db8:b::/48 2001:db8:1::2\nipv6 route ::/0 from 2001:db8:b::/48 2001:db8:2::2\nipv6 route 2001:db8:8::/48 from 2001:db8:a::/48 blackhole");
    // An error while there is none.
    let way = |from: &str, to: &str| String::from_utf8(Command::new("ip").args(["-6", "route", "get", to, "from", from, "iif", "lo"]).output().unwrap().stdout).unwrap();
    eventually("routes", || table().matches(" from 2001:").count() >= 3);
    eventually("by source", || way("2001:db8:a::1", "2001:db8:9::1").contains("dev b0") && way("2001:db8:c::1", "2001:db8:9::1").contains("dev a0"));
    let t = h.run("show ipv6 route").unwrap();
    assert!(t.contains("S>* 2001:db8:9::/48 [1/0]") && t.contains("S>* 2001:db8:9::/48 from 2001:db8:a::/48 [1/0] via 2001:db8:2::2, b0"), "{t}");
    let j: serde_json::Value = serde_json::from_str(&h.run("show ipv6 route json").unwrap()).unwrap();
    assert_eq!(j["2001:db8:9::/48 from 2001:db8:a::/48"][0]["installed"], true, "{j}");
    assert!(h.run("show static routes").unwrap().contains("::/0 from 2001:db8:b::/48\n"));
    // The kernel needs copies of the ordinary route; they follow it.
    conf(&h, "ipv6 route 2001:db8:9::/48 2001:db8:2::9\nno ipv6 route 2001:db8:9::/48 2001:db8:1::2");
    eventually("another ordinary one", || way("2001:db8:c::1", "2001:db8:9::1").contains("2001:db8:2::9"));
    conf(&h, "ipv6 route 2001:db8:9::/48 2001:db8:1::2\nno ipv6 route 2001:db8:9::/48 2001:db8:2::9");
    eventually("the first again", || way("2001:db8:c::1", "2001:db8:9::1").contains("dev a0"));
    assert!(!h.run("show ipv6 route").unwrap().contains("::/1"));
    // Put back if somebody removes it, also after a comparison of everything.
    ip("-6 route del 2001:db8:9::/48 from 2001:db8:a::/48");
    eventually("put back", || way("2001:db8:a::1", "2001:db8:9::1").contains("dev b0"));
    // They follow their next hops.
    ip("link set b1 down");
    eventually("the general one", || way("2001:db8:a::1", "2001:db8:9::1").contains("dev a0"));
    ip("link set b1 up");
    eventually("back", || way("2001:db8:a::1", "2001:db8:9::1").contains("dev b0"));
    h.run("resync").unwrap();
    wait();
    assert!(way("2001:db8:a::1", "2001:db8:9::1").contains("dev b0"));
    assert!(h.run("show running-config").unwrap().contains("ipv6 route 2001:db8:9::/48 from 2001:db8:a::/48 2001:db8:2::2\n"));
    conf(&h, "no ipv6 route 2001:db8:9::/48 from 2001:db8:a::/48 2001:db8:2::2");
    eventually("only that one is gone", || way("2001:db8:a::1", "2001:db8:9::1").contains("dev a0"));
    eventually("nor copies", || !table().contains("2001:db8:9::/48 from "));
    drop(z);
    assert!(!table().contains(" from "), "{}", table());
}

fn have_nft() -> bool {
    have("nftables", Command::new("nft").args(["add", "table", "inet", "probe"]).output().is_ok_and(|s| s.status.success()))
}

/// Rules that change packets, and one that looks at the ECN bits.
#[test]
fn policy_routing_that_changes_packets() {
    if !isolate() || !have_nft() || !can(module_api::kernel::Feature::Filters) {
        return;
    }
    let (r, g1, g2, z, h) = two_ways();
    g2.run(|| ip("addr add 99.0.0.77/32 dev lo"));
    // The first one is in the way of the second for its own packets only.
    conf(&h, "pbr-map M seq 4\n match dst-port 5009\n match ip-protocol udp\n set nexthop 10.2.0.2\n\
        pbr-map M seq 5\n match dst-ip 99.0.0.0/24\n match ecn 1\n set nexthop 10.3.0.2\n set dst-ip 99.0.0.77\n set dst-port 6000\n set dscp ef\n set ecn 0\n\
        pbr-map M seq 6\n match dst-port 5002\n match ip-protocol udp\n set nexthop 10.3.0.2\n set src-ip 10.1.0.99\ninterface p1\n pbr-policy M");
    let send = |port: u16, tos: u32| {
        use std::os::fd::AsFd;
        let s = udp("10.1.0.2:0", None);
        nix::sys::socket::setsockopt(&s.as_fd(), nix::sys::socket::sockopt::Ipv4Tos, &(tos as i32)).unwrap();
        s.send_to(b"hello", ("99.0.0.1", port)).unwrap();
    };
    let listen = |n: &Ns, at: &'static str| {
        let s = n.run(move || udp(at, None));
        s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        s
    };
    let get = |s: &std::net::UdpSocket| s.recv_from(&mut [0; 16]).ok().map(|r| r.1.ip().to_string());
    let (there, here, other) = (listen(&g2, "99.0.0.77:6000"), listen(&g1, "99.0.0.1:5001"), listen(&g1, "99.0.0.1:5009"));
    eventually("changed and sent there", || {
        send(5001, 1);
        get(&there).is_some()
    });
    while get(&here).is_some() {}
    send(5001, 0);
    assert_eq!(get(&here).as_deref(), Some("10.1.0.2"), "without ECN");
    send(5009, 1);
    assert_eq!(get(&other).as_deref(), Some("10.1.0.2"), "the first rule");
    assert_eq!(get(&there), None);
    let source = listen(&g2, "99.0.0.1:5002");
    send(5002, 0);
    assert_eq!(get(&source).as_deref(), Some("10.1.0.99"));
    // Without a next hop neither way nor change.
    r.run(|| ip("link set p3 down"));
    eventually("unchanged", || {
        send(5001, 1);
        get(&here).as_deref() == Some("10.1.0.2")
    });
    let c = h.run("show running-config").unwrap();
    assert!(c.contains(" match ecn 1\n set nexthop 10.3.0.2\n set dst-ip 99.0.0.77\n set dst-port 6000\n set dscp 46\n set ecn 0\n"), "{c}");
    for (w, e) in [("match vlan 5", "the interface of the VLAN"), ("match pcp 1", "the interface of the VLAN")] {
        assert!(h.run(&format!("pbr-map M seq 5 {w}")).unwrap_err().contains(e), "{w}");
    }
    assert!(h.run("pbr-map M seq 5 set src-ip 2001:db8::1").is_err());
    let tables = || r.run(|| String::from_utf8(Command::new("nft").args(["list", "tables"]).output().unwrap().stdout).unwrap());
    assert!(tables().contains("inet frr_pbr"));
    conf(&h, "interface p1\n no pbr-policy");
    eventually("no filters", || !tables().contains("inet frr_pbr"));
    drop(z);
}

#[test]
fn groups_with_backup_and_resilience() {
    if !isolate() {
        return;
    }
    let probe = ["nexthop add id 1 via 127.0.0.2 dev lo", "nexthop add id 2 group 1 type resilient buckets 4"];
    let resilient = !unwanted_objects() && have("resilient next hop groups", have_objects() && probe.iter().all(|c| ip_ok(c)));
    ip_ok("nexthop flush");
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "nexthop-group B\n nexthop 10.0.2.2\nnexthop-group G\n backup-group B\n nexthop 10.0.1.2\n nexthop 10.0.1.3\npbr-map M seq 5\n match dst-ip 99.0.0.0/8\n set nexthop-group G\ninterface a0\n pbr-policy M");
    // An error as long as the table is empty.
    let way = || String::from_utf8(Command::new("ip").args(["route", "show", "table", "10000"]).output().unwrap().stdout).unwrap();
    eventually("first the group", || way().contains("10.0.1.2") && way().contains("10.0.1.3") && !way().contains("10.0.2.2"));
    ip("link set a0 down");
    eventually("then the backup", || way().contains("10.0.2.2"));
    ip("link set a0 up");
    eventually("the group again", || way().contains("10.0.1.2") && !way().contains("10.0.2.2"));
    conf(&h, "nexthop-group G\n resilient buckets 32 idle-timer 60 unbalanced-timer 300");
    if resilient {
        let group = || ip("nexthop show").lines().find(|l| l.contains("resilient")).unwrap_or("").to_string();
        eventually("resilient", || group().contains("buckets 32 idle_timer 60 unbalanced_timer 300"));
        eventually("in use", || way().contains(group().split(' ').nth(1).unwrap_or("?")) && way().contains("10.0.1.2"));
        // Another number of buckets needs another group.
        conf(&h, "nexthop-group G\n resilient buckets 16 idle-timer 60 unbalanced-timer 300");
        eventually("changed", || group().contains("buckets 16 "));
        conf(&h, "nexthop-group G\n nexthop 10.0.1.4");
        eventually("one more", || way().contains("10.0.1.4") && way().contains("10.0.1.2"));
    }
    let c = h.run("show running-config").unwrap();
    assert!(c.contains("nexthop-group G\n resilient buckets ") && c.contains(" backup-group B\n nexthop 10.0.1.2\n"), "{c}");
    conf(&h, "nexthop-group G\n no resilient\n no backup-group");
    eventually("ordinary", || !next_hops().contains("resilient") && way().contains("10.0.1.2"));
    assert!(h.run("nexthop-group G resilient buckets 300 idle-timer 1 unbalanced-timer 1").is_err());
}

/// Statements about when things happen.
#[test]
fn delays() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "ip route 20.0.0.0/8 10.0.1.2\nip protocol static route-map M\nzebra route-map delay-timer 2\nzebra nexthop-group keep 2");
    let route = || !ip("route show 20.0.0.0/8").is_empty();
    wait();
    assert!(!route(), "the map does not exist");
    let t = Instant::now();
    h.set_filters(filters("route-map M permit 10"));
    eventually("after some time", route);
    // Nobody who takes over waits for it.
    assert!(router::handing_over() || t.elapsed() >= Duration::from_millis(1900), "{:?}", t.elapsed());
    // Groups stay for a while, and are used again if there is need.
    let groups = || next_hops().lines().filter(|l| l.contains(" group ")).map(|l| l.split(' ').nth(1).unwrap().to_string()).collect::<Vec<_>>();
    let g = groups();
    assert_eq!(g.len(), usize::from(have_objects()));
    conf(&h, "no ip route 20.0.0.0/8 10.0.1.2");
    eventually("no route", || !route());
    assert_eq!(groups(), g);
    conf(&h, "ip route 20.0.0.0/8 10.0.1.2");
    eventually("route", route);
    assert_eq!(groups(), g);
    let t = Instant::now();
    conf(&h, "no ip route 20.0.0.0/8 10.0.1.2");
    eventually("gone in the end", || groups().is_empty());
    assert!(!have_objects() || t.elapsed() >= Duration::from_millis(1800), "{:?}", t.elapsed());
    // What waits takes effect at once if nothing is to wait any more.
    conf(&h, "no zebra nexthop-group keep\nip route 20.0.0.0/8 10.0.1.2");
    eventually("route", route);
    h.set_filters(filters("route-map M deny 10"));
    conf(&h, "mpls fec nexthop-resolution\nzebra nexthop resolve-via-backup\nip table range 500 600\nno fpm use-next-hop-groups");
    assert!(router::handing_over() || route());
    let c = h.run("show running-config").unwrap();
    for l in ["zebra route-map delay-timer 2", "mpls fec nexthop-resolution", "zebra nexthop resolve-via-backup", "ip table range 500 600", "no fpm use-next-hop-groups"] {
        assert!(c.lines().any(|x| x == l), "{l}\n{c}");
    }
    conf(&h, "no zebra route-map delay-timer");
    eventually("denied", || !route());
}

#[test]
fn labels_for_prefixes() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    let (c, rx) = bgp(&h);
    c.subscribe(Subscription { label_bindings: true, ..Default::default() }).unwrap();
    let is = |l: &[(&str, u32)]| {
        let l: Vec<(Prefix, u32)> = l.iter().map(|(x, l)| (p(x), *l)).collect();
        event(&rx, "bindings", move |e| matches!(e, RibEvent::LabelBindings(b) if *b == l));
    };
    is(&[]);
    conf(&h, "mpls label bind 10.0.0.0/8 100\nmpls label bind 11.0.0.0/8 implicit-null");
    is(&[("10.0.0.0/8", 100), ("11.0.0.0/8", 3)]);
    assert!(h.run("mpls label bind 12.0.0.0/8 100").unwrap_err().contains("in use"));
    assert!(h.run("mpls lsp 100 10.0.1.2 200").unwrap_err().contains("in use"));
    conf(&h, "mpls label bind 10.0.0.0/8 101\nmpls lsp 100 10.0.1.2 200");
    is(&[("10.0.0.0/8", 101), ("11.0.0.0/8", 3)]);
    assert!(h.run("show mpls fec").unwrap().contains("10.0.0.0/8\n  Label: 101, Configured\n"));
    assert!(h.run("show running-config").unwrap().contains("mpls label bind 11.0.0.0/8 implicit-null\n"));
    conf(&h, "no mpls label bind 10.0.0.0/8 101");
    is(&[("11.0.0.0/8", 3)]);
}

/// The export for a receiver that knows neither next hop groups nor replacement.
#[test]
fn plain_export() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, "interface d0\n type veth peer d1\n ip address 10.0.0.1/24\ninterface d1");
    eventually("link", || ip("addr show d0").contains("10.0.0.1/24"));
    let (c, _e) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.0.2", "10.0.0.3"], &["20.0.0.0/24"]);
    eventually("route", || ip("route").contains("20.0.0.0/24"));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    router::stay(true);
    conf(&h, &format!("no fpm use-next-hop-groups\nno fpm use-route-replace\nfpm address 127.0.0.1 port {}", l.local_addr().unwrap().port()));
    let (_s, got) = receiver(&l);
    // The number of next hops of each message about a route; 0: a removal.
    let seen = || got.lock().unwrap().iter().map(|(ty, b)| {
        let hops = [[10, 0, 0, 2], [10, 0, 0, 3]].iter().filter(|a| b.windows(4).any(|w| w == **a)).count();
        assert!(matches!(*ty, libc::RTM_NEWROUTE | libc::RTM_DELROUTE), "type {ty}");
        if *ty == libc::RTM_NEWROUTE { hops } else { 0 }
    }).collect::<Vec<_>>();
    eventually("the route", || seen() == [0, 2]);
    add(&*c, VrfId::DEFAULT, &["10.0.0.3"], &["20.0.0.0/24"]);
    eventually("changed", || seen() == [0, 2, 0, 1]);
}

#[test]
fn others_may_replace_our_routes() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "ip route 20.0.0.0/8 10.0.1.2\nallow-external-route-update");
    let route = || ip("route show 20.0.0.0/8");
    eventually("ours", || route().contains("10.0.1.2"));
    ip("route replace 20.0.0.0/8 via 10.0.2.9 metric 20 proto static");
    wait();
    assert!(route().contains("10.0.2.9"));
    assert!(h.run("show ip route 20.0.0.0/8").unwrap().contains("K>* 20.0.0.0/8 [0/20] via 10.0.2.9"));
    h.run("resync").unwrap();
    wait();
    assert!(route().contains("10.0.2.9"));
    ip("route del 20.0.0.0/8");
    eventually("ours when it is gone", || route().contains("10.0.1.2"));
    ip("route replace 20.0.0.0/8 via 10.0.2.9 metric 20 proto static");
    wait();
    conf(&h, "no allow-external-route-update");
    eventually("ours again", || route().contains("10.0.1.2"));
}

/// Trying out leaves nothing behind, and says which kernel this is.
#[test]
fn what_the_kernel_lacks() {
    if !isolate() {
        return;
    }
    let before = ip("link");
    let missing = zebra::probe::missing();
    eprintln!("this kernel lacks: {missing:?}");
    assert_eq!(ip("link"), before);
    if std::env::var_os("ZEBRA_TEST_ALL").is_some() {
        assert!(missing.is_empty(), "{missing:?}");
    }
    let v: Vec<u32> = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap().split(['.', '-']).take(2).map(|n| n.parse().unwrap()).collect();
    if v < vec![4, 3] {
        use module_api::kernel::Feature::*;
        assert!([Vrf, Mpls, Srv6, Evpn, EvpnMh, ViaV6, RulePorts].iter().all(|f| missing.contains(f)), "{missing:?}");
    }
}

/// A process of MLAG that starts again may get to know its ports before its configuration,
/// so it asks for them later. Nothing has changed until then.
#[test]
fn mlag_answers_whoever_asks() {
    if !isolate() {
        return;
    }
    ip("link add peer0 type veth peer name other");
    let (_z, h) = start();
    let begin = || {
        let (tx, rx) = channel();
        let c = connect(&h, Proto::Mlag, Box::new(move |e| drop(tx.send(e))));
        c.subscribe(Subscription { mlag: true, ..Default::default() }).unwrap();
        (c, rx)
    };
    let ports = |what: &str, rx: &Receiver<RibEvent>| {
        eventually(what, || rx.try_iter().any(|e| matches!(e, RibEvent::MlagPorts(p) if p.peer_link.is_some())));
    };
    let ask = MlagSetup { ask: true, peer_link: "peer0".into(), ..Default::default() };
    let setup = MlagSetup { ask: false, generation: 7, ..ask.clone() };
    let (c, rx) = begin();
    c.set_mlag(Some(ask.clone())).unwrap();
    ports("asked", &rx);
    c.set_mlag(Some(setup)).unwrap();
    let applied = |e: &RibEvent| matches!(e, RibEvent::MlagApplied { generation: 7, .. });
    eventually("the setup in effect", || rx.try_iter().any(|e| applied(&e)));
    c.hold_routes(Duration::from_secs(60)).unwrap();
    drop(c);

    let (c, rx) = begin();
    ports("the next one, not asked", &rx);
    c.set_mlag(Some(ask)).unwrap();
    ports("the next one, asked", &rx);

    // One beside it gets to know everything at once, without the first one being told again.
    c.sync(1).unwrap();
    eventually("silence", || rx.try_iter().any(|e| e == RibEvent::Synced(1)));
    let (d, new) = begin();
    d.sync(2).unwrap();
    let mut all = vec![];
    eventually("everything", || {
        all.extend(new.try_iter());
        all.contains(&RibEvent::Synced(2))
    });
    assert!(all.iter().any(|e| matches!(e, RibEvent::MlagPorts(p) if p.peer_link.is_some())), "{all:?}");
    assert!(all.iter().any(|e| matches!(e, RibEvent::MlagNews(_))) && all.iter().any(applied), "{all:?}");
    let told: Vec<RibEvent> = rx.try_iter().collect();
    assert!(told.is_empty(), "{told:?}");
}

/// The other router has had no answer from a neighbor, and wants us to ask it. Both can have
/// the same MAC address, and so the same link-local one, which then is of no use.
#[test]
fn mlag_asks_for_the_other_router() {
    if !isolate() || !have_v6() || !have("bridges", ip_ok("link add br0 type bridge")) {
        return;
    }
    ip("link add peer0 type veth peer name other");
    let host = Ns::new();
    host.cable("p0", "eth0");
    host.run(|| ip("addr add 2001:db8::9/64 dev eth0 nodad"));
    for a in ["link set peer0 up master br0", "link set p0 up master br0", "link set br0 up", "addr add 2001:db8::fe/64 dev br0 nodad"] {
        ip(a);
    }
    eventually("the usual address", || ip("-6 addr show dev br0 scope link").contains("inet6") && !ip("-6 addr show dev br0").contains("tentative"));
    let (_z, h) = start();
    let (c, _rx) = client(&h, Proto::Mlag);
    c.set_mlag(Some(MlagSetup { peer_link: "peer0".into(), ..Default::default() })).unwrap();
    let state = || ip("-6 neigh show 2001:db8::9 dev br0");
    let answered = |what: &str| eventually(what, || {
        c.mlag_peer(MlagPeer::News(vec![MlagNews::Ask { vlan: 0, ip: "2001:db8::9".parse().unwrap() }])).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        state().contains("REACHABLE") && !state().contains("02:00:00:00:00:99")
    });
    for local in [true, false] {
        if !local {
            ip("-6 addr flush dev br0 scope link");
        }
        host.run(|| ip("-6 neigh flush all"));
        answered("the first time");
        // The answer went to the address that both routers have.
        let asked = host.run(|| ip("-6 neigh show dev eth0"));
        assert!(asked.contains("2001:db8::fe ") && !asked.contains("fe80:"), "{asked}");
        // One that is known is asked again, and can have changed.
        ip("neigh replace 2001:db8::9 dev br0 lladdr 02:00:00:00:00:99 nud stale");
        answered("again");
        ip("neigh del 2001:db8::9 dev br0");
    }
}

/// What `ip monitor` tells while something happens: a prefix must never be without a route.
struct NoGap {
    ip: std::process::Child,
    lines: Receiver<String>,
}

impl NoGap {
    fn start() -> NoGap {
        let mut ip = Command::new("ip").args(["monitor", "route"]).stdout(Stdio::piped()).spawn().unwrap();
        let (tx, lines) = channel();
        let out = std::io::BufRead::lines(std::io::BufReader::new(ip.stdout.take().unwrap()));
        std::thread::spawn(move || out.map_while(Result::ok).for_each(|l| drop(tx.send(l))));
        let m = NoGap { ip, lines };
        // It is listening once it says so.
        eventually("monitor", || {
            noise("add");
            noise("del");
            m.lines.try_iter().count() > 0
        });
        m
    }

    /// `all`: the prefixes, each of which has one route at the start.
    #[track_caller]
    fn end(mut self, all: &[&str]) {
        wait();
        let _ = self.ip.kill();
        let _ = self.ip.wait();
        let lines: Vec<String> = self.lines.iter().collect();
        for p in all {
            let short = p.trim_end_matches("/128").trim_end_matches("/32");
            // By metric, as a new route of IPv4 replaces the one that has the same.
            let mut there = std::collections::BTreeSet::from([20]);
            let mut changes = 0;
            for l in &lines {
                let (gone, l) = l.strip_prefix("Deleted ").map_or((false, l.as_str()), |l| (true, l));
                let l = ["blackhole ", "unreachable "].iter().find_map(|t| l.strip_prefix(t)).unwrap_or(l);
                if l.split(' ').next() != Some(short) {
                    continue;
                }
                let metric: u32 = l.split("metric ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
                if gone { there.remove(&metric) } else { there.insert(metric) };
                changes += 1;
                assert!(!there.is_empty(), "{p} was gone for a while:\n{}", lines.join("\n"));
            }
            assert!(changes > 0, "{p} was not written:\n{}", lines.join("\n"));
        }
    }
}

impl Drop for NoGap {
    fn drop(&mut self) {
        let _ = (self.ip.kill(), self.ip.wait());
    }
}

/// Something for `ip monitor` to see.
fn noise(what: &str) {
    ip(&format!("route {what} blackhole 192.0.2.77"));
}

/// `no zebra nexthop kernel enable` does what it says, at any time.
#[test]
fn routes_without_next_hop_objects() {
    if !isolate() || !have_v6() || !have("next hop objects", can_objects()) {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "interface a0 ipv6 address 2001:db8:1::1/64\ninterface b0 ipv6 address 2001:db8:2::1/64\nzebra nexthop kernel enable");
    conf(&h, "ip route 21.0.0.0/8 blackhole\nipv6 route 2001:db8:21::/48 blackhole\nipv6 route 2001:db8:22::/48 b0");
    let (c, _rx) = bgp(&h);
    let one = ["20.0.0.0/8", "20.1.0.0/16"];
    let six = ["2001:db8:20::/48", "2001:db8:23::/48"];
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &one);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2", "10.0.2.2"], &["30.0.0.0/8"]);
    add(&*c, VrfId::DEFAULT, &["2001:db8:1::2"], &six);
    add(&*c, VrfId::DEFAULT, &["2001:db8:1::2", "2001:db8:2::2"], &["2001:db8:30::/48"]);
    let source = can(module_api::kernel::Feature::Sources);
    if source {
        conf(&h, "ipv6 route 2001:db8:40::/48 from 2001:db8:f::/48 2001:db8:1::2\nipv6 route 2001:db8:40::/48 from 2001:db8:f::/48 2001:db8:2::2");
    }
    let all: Vec<&str> = one.into_iter().chain(six).chain(["30.0.0.0/8", "2001:db8:30::/48", "21.0.0.0/8", "2001:db8:21::/48", "2001:db8:22::/48"]).collect();
    let show = || format!("{}{}", ip("route show metric 20"), ip("-6 route show")).lines().map(str::to_string).collect::<Vec<_>>();
    let ours = |id: &str| ip("nexthop").lines().filter(|l| l.contains("proto zebra") && l.contains(id)).count();
    // All are there, and each once.
    let good = |objects: bool| {
        let (four, all6) = (ip("route show metric 20"), ip("-6 route show"));
        let text = format!("{four}{all6}");
        let metrics = |l: &&str| l.contains("metric 20 ") || l.contains("metric 21 ");
        let lines: Vec<&str> = text.lines().filter(|l| l.contains("proto")).filter(|l| four.contains(*l) || metrics(l)).collect();
        let once = all.iter().all(|p| lines.iter().filter(|l| l.split(' ').any(|w| w == *p)).count() == 1);
        once && lines.iter().all(|l| l.contains("nhid") == (objects && !l.contains(" from "))) && (!objects || !text.contains("metric 21 "))
            && (ours("id") > 0) == objects && text.matches("nexthop via 2001:db8:1::2 dev a0").count() >= usize::from(!source) + 2 * usize::from(source)
    };
    eventually("at first", || good(true));
    assert!(!h.run("show running-config").unwrap().contains("zebra nexthop"));

    for other in ["no zebra nexthop kernel enable", "zebra nexthop proto only"] {
        let m = NoGap::start();
        conf(&h, other);
        eventually("without", || good(false) || { eprintln!("{}\n", show().join("\n")); false });
        m.end(&all);
        assert!(h.run("show running-config").unwrap().contains(&format!("{other}\n")));
        // And works on: other next hops, a link that goes, routes that go, a comparison.
        add(&*c, VrfId::DEFAULT, &["10.0.2.2"], &one[..1]);
        add(&*c, VrfId::DEFAULT, &["2001:db8:2::2"], &six[..1]);
        eventually("elsewhere", || ip("route show 20.0.0.0/8").contains("via 10.0.2.2 dev b0") && ip("-6 route show 2001:db8:20::/48").contains("via 2001:db8:2::2 dev b0"));
        ip("link set b0 down");
        eventually("one is left", || !ip("route show 30.0.0.0/8").contains("b0") && ip("route show 30.0.0.0/8").contains("10.0.1.2")
            && ip("-6 route show 2001:db8:30::/48").contains("via 2001:db8:1::2 dev a0") && ip("route show 20.0.0.0/8").is_empty());
        ip("link set b0 up");
        add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &one[..1]);
        add(&*c, VrfId::DEFAULT, &["2001:db8:1::2"], &six[..1]);
        eventually("back", || good(false));
        h.run("resync").unwrap();
        wait();
        assert!(good(false), "{}", show().join("\n"));

        let m = NoGap::start();
        conf(&h, other.strip_prefix("no ").map_or(format!("no {other}"), String::from).as_str());
        eventually("with", || good(true) || { eprintln!("{}\n", show().join("\n")); false });
        // Those that are there already with the metric are replaced.
        drop(m);
        h.run("resync").unwrap();
        wait();
        assert!(good(true), "{}", show().join("\n"));
    }

    // Back and forth, while routes come and go.
    for n in 0..30 {
        conf(&h, ["no zebra nexthop kernel enable", "zebra nexthop kernel enable"][n % 2]);
        let gw = [["10.0.1.2", "2001:db8:1::2"], ["10.0.2.2", "2001:db8:2::2"]][n / 3 % 2];
        add(&*c, VrfId::DEFAULT, &gw[..1], &["50.0.0.0/8", "50.1.0.0/16"]);
        add(&*c, VrfId::DEFAULT, &gw[1..], &["2001:db8:50::/48", "2001:db8:51::/48"]);
        if n % 4 == 1 {
            let mut b = RouteBatch::new(VrfId::DEFAULT);
            b.withdraw(p("50.1.0.0/16"));
            b.withdraw(p("2001:db8:51::/48"));
            c.submit(b).unwrap();
        }
    }
    let mut b = RouteBatch::new(VrfId::DEFAULT);
    ["50.0.0.0/8", "50.1.0.0/16", "2001:db8:50::/48", "2001:db8:51::/48"].iter().for_each(|x| b.withdraw(p(x)));
    c.submit(b).unwrap();
    eventually("the end", || good(true) && !show().iter().any(|l| l.contains("50.") || l.contains(":50::") || l.contains(":51::")));
}

/// The next run may write routes the other way than the last one.
#[test]
fn objects_and_restart() {
    if !isolate() || !have_v6() || !have("next hop objects", can_objects()) {
        return;
    }
    let dir = std::env::temp_dir().join(format!("zebra-objects-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("zebra.conf");
    let opt = Options { config: Some(file.clone()), retain: true, ..Default::default() };
    let base = format!("{TWO_LINKS}\ninterface a0\n ipv6 address 2001:db8:1::1/64\nip route 21.0.0.0/8 10.0.1.2\nipv6 route 2001:db8:21::/48 2001:db8:1::2\n");
    let show = || format!("{}{}", ip("route"), ip("-6 route"));
    let ours = |t: &str| t.lines().filter(|l| l.contains("metric 20 ") || l.contains("metric 21 ")).map(str::to_string).collect::<Vec<_>>();
    // What the previous one had, and then the present one. The last one only ends.
    let runs = [false, true, false, false, true, true];
    for (n, objects) in runs.into_iter().enumerate() {
        for graceful in [0, 3] {
            std::fs::write(&file, format!("{}{base}", if objects { "" } else { "no zebra nexthop kernel enable\n" })).unwrap();
            let last = (n, graceful) == (runs.len() - 1, 3);
            let z = Zebra::start(Options { graceful: Duration::from_secs(graceful), retain: !last, ..opt.clone() }).unwrap();
            let (c, _rx) = bgp(&z.handle());
            // From the previous run, 30.0.0.0/8 and the like are left.
            add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
            add(&*c, VrfId::DEFAULT, &["2001:db8:1::2"], &["2001:db8:20::/48"]);
            let want = ["20.0.0.0/8", "21.0.0.0/8", "2001:db8:20::/48", "2001:db8:21::/48"];
            let good = || {
                let t = ours(&show());
                t.len() == 4 && want.iter().all(|w| t.iter().any(|l| l.contains(w))) && t.iter().all(|l| l.contains("nhid") == objects && (!objects || !l.contains("metric 21 ")))
            };
            eventually("as it should be", || good() || { eprintln!("run {n} {objects} {graceful}:\n{}", ours(&show()).join("\n")); false });
            eventually("no other objects", || ip("nexthop").lines().filter(|l| l.contains("proto zebra")).count() == if objects { 4 } else { 0 });
            wait();
            assert!(good(), "{}", show());
            add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["30.0.0.0/8"]);
            add(&*c, VrfId::DEFAULT, &["2001:db8:1::2"], &["2001:db8:30::/48"]);
            eventually("more", || ours(&show()).len() == 6);
            drop(z);
            eventually("the end is known", || c.flush(None).is_err());
            assert_eq!(ours(&show()).len(), if last { 0 } else { 6 }, "{}", show());
        }
    }
    assert!(!ip("nexthop").contains("proto zebra"));
    std::fs::remove_dir_all(dir).unwrap();
}

/// What happens to routes if other programs delete next hop objects, or the link flaps
/// faster than anyone can look.
#[test]
fn next_hops_come_back() {
    if !isolate() || !have_v6() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "interface a0 ipv6 address 2001:db8:1::1/64\ninterface b0 ipv6 address 2001:db8:2::1/64\nipv6 route 2001:db8:22::/48 a0");
    // As in reality, where a route map gives the source address.
    ip("addr add 192.0.2.10/32 dev lo");
    ip("-6 addr add 2001:db8:f::10/128 dev lo");
    let maps = "route-map SRC permit 10\n set src 192.0.2.10\nroute-map SRC6 permit 10\n set src 2001:db8:f::10";
    h.set_filters(filters(maps));
    conf(&h, "ip protocol bgp route-map SRC\nipv6 protocol any route-map SRC6");
    let (c, _rx) = bgp(&h);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    add(&*c, VrfId::DEFAULT, &["10.0.1.2", "10.0.2.2"], &["30.0.0.0/8"]);
    add(&*c, VrfId::DEFAULT, &["2001:db8:1::2"], &["2001:db8:20::/48"]);
    add(&*c, VrfId::DEFAULT, &["2001:db8:1::2", "2001:db8:2::2"], &["2001:db8:30::/48"]);
    let good = || {
        let (four, six) = (ip("route"), ip("-6 route"));
        let there = |t: &str, p: &str, src: &str, hops: usize| {
            let mut l = t.lines().skip_while(|l| !l.starts_with(p));
            let first = l.next().unwrap_or_default().to_string();
            // A group with one member is listed like any other for IPv6.
            first.contains(&format!("src {src} ")) && l.take_while(|l| l.starts_with('\t')).count().max(1) == hops
        };
        there(&four, "20.0.0.0/8 ", "192.0.2.10", 1) && there(&four, "30.0.0.0/8 ", "192.0.2.10", 2)
            && ["2001:db8:20::/48 ", "2001:db8:22::/48 "].iter().all(|p| there(&six, p, "2001:db8:f::10", 1)) && there(&six, "2001:db8:30::/48 ", "2001:db8:f::10", 2)
    };
    let settle = |what: &str| eventually(what, || good() || { eprintln!("{what}:\n{}{}{}", ip("route"), ip("-6 route"), next_hops()); false });
    for objects in [true, false] {
        if !objects {
            conf(&h, "no zebra nexthop kernel enable");
        }
        settle("at first");
        let ids = |groups: bool| next_hops().lines().filter(|l| l.contains("proto zebra") && l.contains(" group ") == groups).map(|l| l.split(' ').nth(1).unwrap().to_string()).collect::<Vec<_>>();
        eventually("objects", || ids(false).is_empty() != (objects && have_objects()));
        // One after the other; with a single one, the groups it is in go as well.
        for groups in [true, false] {
            for id in ids(groups) {
                let _ = ip_ok(&format!("nexthop del id {id}"));
                settle(&format!("without {id}"));
            }
        }
        if have_objects() {
            // This is what systemd-networkd does to what it does not know.
            for _ in 0..5 {
                ip("nexthop flush");
                settle("flushed");
            }
            ip("nexthop flush protocol 11");
            settle("flushed again");
        }
        for n in 0..40 {
            let dev = ["a0", "b0"][n / 2 % 2];
            // The carrier goes with the other end.
            let dev = if n % 3 == 0 { dev.replace('0', "1") } else { dev.to_string() };
            ip(&format!("link set {dev} down"));
            std::thread::sleep(Duration::from_millis([0, 0, 1, 5, 30][n % 5]));
            ip(&format!("link set {dev} up"));
            if n % 8 == 7 {
                settle(&format!("after flap {n}"));
            }
        }
        settle("after all flaps");
        h.run("resync").unwrap();
        wait();
        assert!(good(), "{}{}", ip("route"), ip("-6 route"));
    }
}
