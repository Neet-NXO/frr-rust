//! What others see of it when a process of the RIB takes over from another one: see
//! `server::handover`.

use super::*;
use module_api::{Context, Instance, Module, Services, Setup, Stop};
use router::Changes;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

type Client = (Box<dyn RibClient>, Receiver<RibEvent>);

/// From another process, with all that one can ask for.
fn asks_for_everything(h: &Handle, proto: Proto) -> Client {
    let (tx, rx) = channel();
    let c = ipc::connect(&h.socket(), proto, Box::new(move |e| drop(tx.send(e)))).unwrap();
    c.subscribe(Subscription {
        interfaces: true, vrfs: true, fib_results: true, evpn: true, locators: true, static_sids: true, vxlan_groups: true, multicast_table: true, label_bindings: true, mlag: true,
        redistribute: vec![Proto::Kernel, Proto::Connected, Proto::Static, Proto::Bgp, Proto::SrTe],
    }).unwrap();
    (c, rx)
}

/// All that it has been told until now.
#[track_caller]
fn told(c: &Client) -> Vec<RibEvent> {
    c.0.sync(77).unwrap();
    let next = || c.1.recv_timeout(Duration::from_secs(20)).expect("an answer");
    std::iter::repeat_with(next).take_while(|e| *e != RibEvent::Synced(77)).collect()
}

fn nft() -> String {
    Command::new("nft").args(["list", "ruleset"]).output().map(|o| String::from_utf8(o.stdout).unwrap()).unwrap_or_default()
}

/// What the kernel has of us, and what others have told it.
fn kernel() -> String {
    ["-d route show table all", "-d -6 route show table all", "nexthop", "rule", "-6 rule", "link", "addr", "-f mpls route"].iter().filter(|a| ip_ok(a)).map(|a| ip(a)).collect::<String>() + &nft()
}

/// A bit of everything, and clients that follow it all. Between them and the kernel nothing is
/// said when nothing has changed.
#[test]
fn nobody_is_told_anything_again() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    conf(&h, "interface d0\n type veth peer d1\n ip address 10.0.9.1/24\n shutdown\nip route 99.0.0.0/8 10.0.1.2\nip route 98.0.0.0/8 10.0.8.8\nip route 97.0.0.0/8 blackhole 200\n\
        mpls label bind 30.0.0.0/8 200\nrouter-id 1.2.3.4\nnexthop-group G\n nexthop 10.0.2.2\npbr-map M seq 5\n match dst-ip 99.0.0.0/24\n set nexthop-group G\ninterface a0\n pbr-policy M");
    if have_vrf() {
        conf(&h, "vrf RED\n table 10\n ip route 10.0.0.0/8 10.9.0.2\ninterface r0\n type veth peer r1\n ip address 10.9.0.1/24\n master RED");
    }
    if have_v6() {
        conf(&h, "segment-routing\n srv6\n  locators\n   locator MAIN\n    prefix fc00:0:1::/48\ninterface b0\n ipv6 address 2001:db8::1/64");
    }
    if have_vxlan() {
        conf(&h, "interface br10\n type bridge\n ip address 10.10.0.1/24\ninterface vx100\n type vxlan 100 local 10.0.1.1\n master br10\ninterface p1\n type veth peer p2\n master br10");
    }
    let clients = [Proto::Bgp, Proto::SrTe, Proto::Isis].map(|p| asks_for_everything(&h, p));
    let [(bgp, _), (te, _), (igp, _)] = &clients;
    add(&**bgp, VrfId::DEFAULT, &["10.0.1.2", "10.0.2.2"], &["20.0.0.0/8", "21.0.0.0/8"]);
    // Not to be used, and not to be reached.
    add(&**bgp, VrfId::DEFAULT, &["10.0.2.2"], &["99.0.0.0/8"]);
    add(&**bgp, VrfId::DEFAULT, &["10.7.7.7"], &["22.0.0.0/8"]);
    let a = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    for x in ["10.0.1.2", "10.0.8.8", "99.1.1.1"] {
        bgp.track_nexthop(VrfId::DEFAULT, a(x)).unwrap();
    }
    bgp.track_colored(VrfId::DEFAULT, a("10.0.1.2"), 7).unwrap();
    bgp.allocate_labels(100).unwrap();
    te.set_policy(7, a("10.0.1.2"), Some(NextHopGroup::new(vec![NextHop::gateway(a("10.0.2.2"))], false))).unwrap();
    te.set_policy(8, a("10.0.1.2"), Some(NextHopGroup::new(vec![NextHop::gateway(a("10.6.6.6"))], false))).unwrap();
    igp.set_protodown(net_index("b1"), false).unwrap();
    if can(module_api::kernel::Feature::Mpls) {
        igp.set_label(1111, Some(LabelAction::Forward(NextHopGroup::new(vec![NextHop::gateway(a("10.0.1.2")).with_encap(label(1112).into())], false)))).unwrap();
    }
    let mut watch = wire::dial(&h.socket(), wire::WATCH).unwrap();
    watch.set_nonblocking(true).unwrap();
    // Addresses are being tried, bridge ports begin to work.
    let mut quiet = Instant::now();
    let end = quiet + Duration::from_secs(60);
    while quiet.elapsed() < Duration::from_secs(3) {
        if clients.iter().any(|c| !told(c).is_empty()) {
            quiet = Instant::now();
        }
        assert!(Instant::now() < end, "it never becomes quiet");
        std::thread::sleep(Duration::from_millis(50));
    }
    let shown = || ["show running-config", "show ip route json", "show ip route vrf all json", "show ip nht json", "show evpn vni json", "show label-table", "show pbr map"].map(|c| h.run(c).unwrap());
    let (before, there) = (shown(), kernel());
    let mut changes = Changes::new(&std::fs::File::open("/proc/thread-self/ns/net").unwrap());
    for _ in 0..5 {
        h.replace().unwrap();
        for (c, who) in clients.iter().zip(["BGP", "SR-TE", "IS-IS"]) {
            assert_eq!(told(c), [], "{who} has been told something");
        }
    }
    let written: Vec<u16> = changes.all().into_iter().filter(|t| !matches!(*t, libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH | libc::RTM_GETNEIGH)).collect();
    assert!(written.is_empty(), "messages from the kernel: {written:?}");
    let now = kernel();
    there.lines().zip(now.lines()).for_each(|(a, b)| assert_eq!(a, b));
    assert_eq!(there.lines().count(), now.lines().count());
    let after = shown();
    before.iter().zip(&after).for_each(|(b, a)| assert_eq!(b.replace(|c: char| c.is_ascii_digit(), "0"), a.replace(|c: char| c.is_ascii_digit(), "0")));
    assert_eq!(std::io::Read::read(&mut watch, &mut [0]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);

    // It works for them as before.
    ip("link set a1 down");
    let RibEvent::NextHop(s) = event(&clients[0].1, "next hop lost", |e| matches!(e, RibEvent::NextHop(s) if s.addr == a("99.1.1.1"))) else { unreachable!() };
    assert!(s.reachable, "through the route of BGP");
    clients[0].0.flush(None).unwrap();
    eventually("withdrawn", || !ip("route").contains("20.0.0.0/8"));
    event(&clients[1].1, "withdrawn", |e| matches!(e, RibEvent::Redistribute { routes, .. } if routes.iter().any(|r| r.prefix == p("20.0.0.0/8"))));
}

/// Send packets to `dst` all the time during `f`. Each of them has to get to `to`.
#[track_caller]
fn none_is_lost<T>(to: &Ns, dst: &'static str, f: impl FnOnce() -> T) -> T {
    let rx = to.run(move || udp(dst, None));
    let tx = udp("10.1.0.2:0", None);
    let end = AtomicBool::new(false);
    std::thread::scope(|s| {
        let (tx, end) = (&tx, &end);
        let sends = s.spawn(move || {
            let mut n = 0u32;
            while !end.load(Ordering::Relaxed) {
                tx.send_to(&n.to_be_bytes(), dst).unwrap();
                n += 1;
                std::thread::sleep(Duration::from_millis(1));
            }
            n
        });
        let gets = s.spawn(move || {
            let (mut n, mut b) = (0u32, [0; 4]);
            rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            while rx.recv(&mut b).is_ok() {
                n += 1;
            }
            n
        });
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        end.store(true, Ordering::Relaxed);
        let (sent, got) = (sends.join().unwrap(), gets.join().unwrap());
        let r = r.unwrap_or_else(|e| std::panic::resume_unwind(e));
        assert!(sent > 100, "{sent} packets are not enough");
        assert_eq!(got, sent, "packets to {dst}");
        r
    })
}

/// Packets go on, by routes, by rules and through filters, also when something fails.
#[test]
fn packets_go_on() {
    if !isolate() || !have_nft() || !can(module_api::kernel::Feature::RulePorts) {
        return;
    }
    let (r, g1, g2, _z, h) = two_ways();
    conf(&h, "nexthop-group G\n nexthop 10.3.0.2\npbr-map M seq 5\n match dst-port 5001\n match ip-protocol udp\n set nexthop-group G\ninterface p1\n pbr-policy M");
    let c = asks_for_everything(&h, Proto::Bgp);
    let drops = FlowRule {
        ipv6: false,
        matches: vec![FlowMatch::DestinationPort(vec![(5002, 5002)])],
        actions: FlowActions { rate_bytes: Some(0), ..Default::default() },
        interfaces: vec![],
    };
    c.0.set_flows(VrfId::DEFAULT, vec![drops]).unwrap();
    // Better than the static one, which has the same way.
    add(&*c.0, VrfId::DEFAULT, &["10.2.0.2"], &["99.0.0.1/32"]);
    reaches(None, "10.1.0.2:0", &g2, None, "99.0.0.1:5001");
    reaches(None, "10.1.0.2:0", &g1, None, "99.0.0.1:5000");
    eventually("filter", || !arrives(&g1, "99.0.0.1:5002"));
    let id = r.tid;
    let counted = || -> Vec<u64> {
        let o = Command::new("nsenter").args(["-t", &id.to_string(), "-n", "nft", "list", "ruleset"]).output().unwrap();
        String::from_utf8(o.stdout).unwrap().split("packets ").skip(1).map(|t| t.split(' ').next().unwrap().parse().unwrap()).collect()
    };
    let mut before = counted();
    none_is_lost(&g1, "99.0.0.1:5000", || none_is_lost(&g2, "99.0.0.1:5001", || never_reaches(&g1, "99.0.0.1:5002", || {
        for i in 0..6 {
            h.replace().unwrap();
            let now = counted();
            assert!(now.len() == before.len() && now.iter().zip(&before).all(|(n, b)| n >= b), "counters go on: {before:?} {now:?}");
            before = now;
            // The next one begins with something to do.
            add(&*c.0, VrfId::DEFAULT, &["10.2.0.2"], &[&format!("50.0.{i}.0/24")]);
        }
    })));
    assert!(r.run(|| ip("route")).contains("50.0.5.0/24"));
}

/// Not everybody can come along. Then nothing changes for anybody, though time has passed.
#[test]
fn the_old_one_goes_on() {
    if !isolate() {
        return;
    }
    router::stay(true);
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let far = asks_for_everything(&h, Proto::Bgp);
    add(&*far.0, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
    let (tx, rx) = channel();
    let near = h.connect(Proto::Ospf, Box::new(move |e| drop(tx.send(e)))).unwrap();
    add(&*near, VrfId::DEFAULT, &["10.0.2.2"], &["30.0.0.0/8"]);
    let both = || ip("route").matches("proto").count();
    eventually("routes", || ip("route").contains("20.0.0.0/8") && ip("route").contains("30.0.0.0/8"));
    std::thread::sleep(Duration::from_millis(500));
    let (_, n) = (told(&far), both());
    for _ in 0..3 {
        assert_eq!(h.replace(), Err("it has clients in its own process, which cannot come along".into()));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(told(&far), []);
    }
    assert_eq!(rx.try_iter().count(), 0);
    assert_eq!(both(), n);
    // Both can do something, and after the end of the one it is possible.
    add(&*near, VrfId::DEFAULT, &["10.0.2.2"], &["31.0.0.0/8"]);
    add(&*far.0, VrfId::DEFAULT, &["10.0.1.2"], &["21.0.0.0/8"]);
    eventually("more", || both() == n + 2);
    drop(near);
    eventually("withdrawn", || both() == n);
    h.replace().unwrap();
    assert!(told(&far).iter().all(|e| !matches!(e, RibEvent::Interface(_) | RibEvent::Closed)));
}

/// A module that is restarted leaves everything where it is, and tells no host that this
/// router is gone. The next one goes on from there.
#[test]
fn a_restart_of_the_module() {
    if !isolate() {
        return;
    }
    let v6 = have_v6();
    let start = |restarted, services: &Services| -> Arc<dyn Instance> {
        let m = zebra::module::ZebraModule { graceful: Duration::ZERO, retain: false };
        let on_failure = Box::new(|f: module_api::Failure| panic!("{}", f.reason));
        let i = m.start(Context::new(Setup { module: "zebra", generation: 0, restarted, takes_over: false, state_dir: "/".into(), services: services.clone(), on_failure })).unwrap();
        let mut text = "ip route 99.0.0.0/8 10.0.1.2\nnexthop-group G\n nexthop 10.0.2.2\npbr-map M seq 5\n match dst-ip 99.0.0.0/24\n set nexthop-group G\ninterface a0\n pbr-policy M\n".to_string();
        if v6 {
            text += "ipv6 forwarding\ninterface a0\n ipv6 address 2001:db8:1::1/64\n no ipv6 nd suppress-ra\n";
        }
        for (r, l) in i.configure(&module_api::config::parse(&text)).into_iter().zip(text.lines()) {
            assert_eq!(r, Ok(()), "{l}");
        }
        i.loaded(true);
        i
    };
    let host = Ns::new();
    host.cable("a0", "eth0");
    ip("addr add 10.0.1.1/24 dev a0");
    ip("link add b0 type veth peer name b1");
    ip("addr add 10.0.2.1/24 dev b0");
    ip("link set b1 up");
    ip("link set b0 up");
    if v6 {
        host.run(|| std::fs::write("/proc/sys/net/ipv6/conf/eth0/accept_ra", "2").unwrap());
    }
    let (services, connected) = (Services::default(), channel::<Result<Client, RibClosed>>());
    let _watch = services.watch::<dyn RibService>(move |s| {
        let Some(s) = s else { return };
        let (tx, rx) = channel();
        let _ = connected.0.send(s.connect(Proto::Bgp, Box::new(move |e| drop(tx.send(e)))).map(|c| (c, rx)));
    });
    let next = || {
        let c = connected.1.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        add(&*c.0, VrfId::DEFAULT, &["10.0.1.2"], &["20.0.0.0/8"]);
        let drops = FlowRule { ipv6: false, matches: vec![FlowMatch::DestinationPort(vec![(5001, 5001)])], actions: FlowActions { rate_bytes: Some(0), ..Default::default() }, interfaces: vec![] };
        c.0.set_flows(VrfId::DEFAULT, vec![drops]).unwrap();
        c.0.flows_complete().unwrap();
        c
    };
    let filters = have_nft();
    let there = || {
        let r = ip("route");
        r.contains("20.0.0.0/8") && r.contains("99.0.0.0/8") && ip("rule").contains("304:") && (!filters || nft().contains("table inet frr_flowspec"))
    };
    let i = start(false, &services);
    let _first = next();
    eventually("all of it", there);
    let known = move || !v6 || host.run(|| ip("-6 route")).contains("default via fe80:");
    eventually("router", &known);
    let before = kernel();
    i.stop(Stop::Restart);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(kernel(), before);
    assert!(known(), "it said goodbye");

    let i = start(true, &services);
    let second = next();
    for _ in 0..50 {
        assert!(there() && known(), "{}{}{}", ip("route"), ip("rule"), nft());
        std::thread::sleep(Duration::from_millis(20));
    }
    second.0.sweep().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(there());
    // Not so at a normal end.
    i.stop(Stop::Shutdown);
    assert!(!ip("route").contains("20.0.0.0/8") && !ip("rule").contains("304:") && !nft().contains("frr_flowspec"));
    eventually("goodbye", || !v6 || !known());
}
