//! What others see of it when a process of the RIB takes over from another one: see
//! `server::handover`.

use super::*;
use module_api::{Context, Instance, Module, Services, Setup, Stop};
use router::Changes;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

type Client = (Box<dyn RibClient>, Receiver<RibEvent>);

/// The kernel gives IPv6 addresses at once, and not a second later in the middle of a test.
fn isolate() -> bool {
    super::isolate() && {
        let _ = std::fs::write("/proc/sys/net/ipv6/conf/default/accept_dad", "0");
        true
    }
}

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
    let all = ["-d route show table all", "-d -6 route show table all", "nexthop", "rule", "-6 rule", "link", "addr", "-f mpls route"].iter().filter(|a| ip_ok(a)).map(|a| ip(a)).collect::<String>() + &nft();
    // Time goes on.
    all.split_inclusive(' ').filter(|w| !w.trim_end().ends_with("sec")).collect()
}

/// A bit of everything, and clients that follow it all. Between them and the kernel nothing is
/// said when nothing has changed.
#[test]
fn nobody_is_told_anything_again() {
    if !isolate() {
        return;
    }
    let v6 = have_v6();
    let a = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let (_z, h) = start();
    let bfd = bfd_api::mock::MockBfd::new();
    h.set_bfd(Some(Arc::new(bfd.clone())));
    conf(&h, TWO_LINKS);
    conf(&h, "interface d0\n type veth peer d1\n ip address 10.0.9.1/24\n shutdown\nip route 99.0.0.0/8 10.0.1.2\nip route 98.0.0.0/8 10.0.8.8\nip route 97.0.0.0/8 blackhole 200\n\
        mpls label bind 30.0.0.0/8 200\nrouter-id 1.2.3.4\nnexthop-group G\n nexthop 10.0.2.2\npbr-map M seq 5\n match dst-ip 99.0.0.0/24\n set nexthop-group G\ninterface a0\n pbr-policy M\n\
        ip route 96.0.0.0/8 10.0.1.2 bfd\nip route 96.0.0.0/8 10.0.2.2 200");
    h.set_filters(filters("ip prefix-list L permit 96.0.0.0/3 le 32\nip prefix-list L permit 20.0.0.0/6 le 32\nroute-map R permit 10\n match ip address prefix-list L"));
    conf(&h, "ip protocol bgp route-map R");
    eventually("BFD", || bfd.sessions().len() == 1);
    bfd.set(a("10.0.1.2"), bfd_api::SessionState::Up);
    if have_vrf() {
        conf(&h, "vrf RED\n table 10\n ip route 10.0.0.0/8 10.9.0.2\ninterface r0\n type veth peer r1\n ip address 10.9.0.1/24\n master RED");
    }
    if v6 {
        conf(&h, "segment-routing\n srv6\n  locators\n   locator MAIN\n    prefix fc00:0:1::/48\ninterface b0\n ipv6 address 2001:db8::1/64\n ipv6 nd ra-interval 600\n ipv6 nd prefix 2001:db8::/64\n no ipv6 nd suppress-ra");
    }
    let vxlan = have_vxlan();
    if vxlan {
        conf(&h, "evpn mh startup-delay 0\ninterface br10\n type bridge\n ip address 10.10.0.1/24\ninterface vx100\n type vxlan 100 local 10.0.1.1\n master br10\ninterface p1\n type veth peer p2\n master br10\n\
            evpn mh es-id 7\n evpn mh es-sys-mac 00:11:22:33:44:55\ninterface p3\n type veth peer p4\n master br10");
    }
    let clients = [Proto::Bgp, Proto::SrTe, Proto::Isis].map(|p| asks_for_everything(&h, p));
    let [(bgp, _), (te, _), (igp, _)] = &clients;
    add(&**bgp, VrfId::DEFAULT, &["10.0.1.2", "10.0.2.2"], &["20.0.0.0/8", "21.0.0.0/8"]);
    // Not to be used, and not to be reached.
    add(&**bgp, VrfId::DEFAULT, &["10.0.2.2"], &["99.0.0.0/8"]);
    add(&**bgp, VrfId::DEFAULT, &["10.7.7.7"], &["22.0.0.0/8"]);
    for x in ["10.0.1.2", "10.0.8.8", "99.1.1.1"] {
        bgp.track_nexthop(VrfId::DEFAULT, a(x)).unwrap();
    }
    bgp.track_colored(VrfId::DEFAULT, a("10.0.1.2"), 7).unwrap();
    bgp.allocate_labels(100).unwrap();
    te.set_policy(7, a("10.0.1.2"), Some(NextHopGroup::new(vec![NextHop::gateway(a("10.0.2.2"))], false))).unwrap();
    te.set_policy(8, a("10.0.1.2"), Some(NextHopGroup::new(vec![NextHop::gateway(a("10.6.6.6"))], false))).unwrap();
    igp.set_protodown(net_index("d1"), true).unwrap();
    if can(module_api::kernel::Feature::Mpls) {
        conf(&h, "interface b0\n mpls enable\nmpls lsp 2000 10.0.2.2 2001");
        igp.set_label(1111, Some(LabelAction::Forward(NextHopGroup::new(vec![NextHop::gateway(a("10.0.1.2")).with_encap(label(1112))], false)))).unwrap();
    }
    bgp.set_fec(p("20.0.0.0/8"), vec![FecLabel { gateway: a("10.0.1.2"), ifindex: 0, label: 1113 }]).unwrap();
    let filters = have_nft();
    if filters {
        conf(&h, "pbr-map M seq 6\n match dst-port 5003\n match ip-protocol udp\n set nexthop 10.0.2.2\n set dscp ef");
        let drops = |port| FlowRule { ipv6: false, matches: vec![FlowMatch::DestinationPort(vec![(port, port)])], actions: FlowActions { rate_bytes: Some(0), ..Default::default() }, interfaces: vec![] };
        bgp.set_flows(VrfId::DEFAULT, vec![drops(5001), drops(5002)]).unwrap();
    }
    if v6 {
        bgp.set_advertise(net_index("a0"), true).unwrap();
        bgp.set_sid("fc00:0:1::7".parse().unwrap(), Some(SidAction::End)).unwrap();
    }
    if vxlan {
        let mac = |n| [2, 0, 0, 0, 0, n];
        let there = |dest, seq| Some(RemoteMac { dest, flags: Default::default(), seq });
        let far = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        bgp.set_flood(100, a("10.0.1.2"), true).unwrap();
        bgp.set_remote_mac(100, mac(1), None, there(MacDest::Vtep(a("10.0.1.2")), 0)).unwrap();
        bgp.set_remote_mac(100, mac(2), Some(a("10.10.0.2")), there(MacDest::Vtep(a("10.0.1.2")), 5)).unwrap();
        bgp.set_es_vteps(far, vec![a("10.0.1.2"), a("10.0.2.2")]).unwrap();
        bgp.set_remote_mac(100, mac(3), None, there(MacDest::Segment(far), 1)).unwrap();
        igp.set_mlag(Some(MlagSetup { peer_link: "p3".into(), ..Default::default() })).unwrap();
        assert!(Command::new("bridge").args("fdb add 02:00:00:00:00:09 dev p1 master".split(' ')).status().unwrap().success());
    }
    // Its routes stay for a while.
    let (gone, _) = client(&h, Proto::Ospf);
    add(&*gone, VrfId::DEFAULT, &["10.0.1.2"], &["40.0.0.0/8"]);
    gone.hold_routes(Duration::from_secs(1000)).unwrap();
    drop(gone);
    let mut watch = wire::dial(&h.socket(), wire::WATCH).unwrap();
    watch.set_nonblocking(true).unwrap();
    eventually("all of it", || ip("route").contains("40.0.0.0/8") && ip("route").contains("96.0.0.0/8 "));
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
    if std::env::var_os("ZEBRA_TEST_RECORD").is_some() {
        h.record();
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
    let l = told(&far);
    assert!(l.iter().all(|e| !matches!(e, RibEvent::Interface(_) | RibEvent::Closed)), "{l:?}");
}

/// Rules that change faster than the kernel gets them do not keep the old one from ending.
#[test]
fn rules_change_all_the_time() {
    if !isolate() || !have_nft() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let c = asks_for_everything(&h, Proto::Bgp);
    let to = |n: u16, all: u16| -> Vec<FlowRule> {
        (0..all).map(|i| {
            let mut actions = FlowActions::default();
            if i % 100 == 0 {
                actions.redirect_to = Some(std::net::Ipv4Addr::new(10, 0, 1 + (n / 3 % 2) as u8, 2 + (n % 5) as u8).into());
            }
            FlowRule { ipv6: false, matches: vec![FlowMatch::DestinationPort(vec![(n + i, n + i)])], actions, interfaces: vec![] }
        }).collect()
    };
    c.0.set_flows(VrfId::DEFAULT, to(1000, 300)).unwrap();
    eventually("the first filter", || nft().contains("dport 1000 "));
    let end = AtomicBool::new(false);
    let r = std::thread::scope(|s| {
        s.spawn(|| for n in 1001.. {
            c.0.set_flows(VrfId::DEFAULT, to(n, 300)).unwrap();
            if end.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(3));
        });
        std::thread::sleep(Duration::from_millis(200));
        let r: Vec<_> = (0..5).map(|_| h.replace()).collect();
        end.store(true, Ordering::Relaxed);
        r
    });
    assert_eq!(r, vec![Ok(()); 5]);
    c.0.set_flows(VrfId::DEFAULT, to(9000, 200)).unwrap();
    eventually("the last filter", || nft().contains("dport 9199 ") && !nft().contains("dport 9200 "));
    // One table, and the way to it.
    eventually("the rest", || ip("rule").lines().count() == 4 && ip("route show table all").matches("default").count() == 1);
    assert!(ip("route show table all").contains("via 10.0.1.2 "), "{}", ip("route show table all"));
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

/// In the middle of a flood of changes nothing is lost, and nothing is done twice.
#[test]
fn routes_in_motion() {
    if !isolate() {
        return;
    }
    let (_z, h) = start();
    conf(&h, TWO_LINKS);
    let (c, events) = asks_for_everything(&h, Proto::Bgp);
    // Its own start has to be over, which the flood would delay.
    eventually("the first one", || h.replace().is_ok());
    let all: Vec<Prefix> = (0..1000).map(|i| Prefix::v4(20 << 24 | i << 8, 24)).collect();
    let end = AtomicBool::new(false);
    /// Also if something fails, or the flood would go on.
    struct End<'a>(&'a AtomicBool);
    impl Drop for End<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let (c, events) = std::thread::scope(|s| {
        let ending = End(&end);
        let (all, end) = (&all, &end);
        let flood = s.spawn(move || {
            let mut n = 0;
            // The last round is always the same.
            while !end.load(Ordering::Relaxed) || n % 6 != 0 {
                for part in all.chunks(100) {
                    let mut b = RouteBatch::new(VrfId::DEFAULT);
                    let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway(["10.0.1.2", "10.0.2.2"][n % 2].parse().unwrap()), 20));
                    // A third of them comes and goes.
                    part.iter().enumerate().for_each(|(i, p)| if n % 3 == 1 && i % 3 == 0 { b.withdraw(*p) } else { b.add(*p, a) });
                    c.submit(b).unwrap();
                }
                n += 1;
                // Some rounds are always under way, but not more and more of them if the machine
                // has other things to do: nobody could write them in the time there is.
                c.sync(n as u64).unwrap();
                while n > 5 && events.recv_timeout(Duration::from_secs(20)).unwrap() != RibEvent::Synced(n as u64 - 5) {}
                // Where time is simulated, it passes only for those who wait.
                std::thread::sleep(Duration::from_millis(1));
            }
            (c, events)
        });
        // While many others need the kernel, its answers can take longer than a hand-over waits.
        let slow = |r: &Result<(), String>| r.as_ref().is_err_and(|e| e == "routes are being written");
        for _ in 0..4 {
            (0..10).map(|_| h.replace()).find(|r| !slow(r)).expect("it is too slow").unwrap();
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(ending);
        flood.join().unwrap()
    });
    c.sync(0).unwrap();
    while events.recv_timeout(Duration::from_secs(20)).unwrap() != RibEvent::Synced(0) {}
    // For some time, as a round before the last one can still be on its way to the kernel. It
    // looks the same in between.
    let mut times = 0;
    eventually("all routes", || {
        let now = ip("route show proto bgp");
        let good = now.lines().filter(|l| l.contains(" via 10.0.2.2 dev b0 ")).count();
        times = if (good, now.lines().count()) == (all.len(), all.len()) { times + 1 } else { 0 };
        times == 5
    });
    assert!(h.run("show memory").unwrap().contains("Failed installations   0"));
    drop(c);
    eventually("withdrawn", || ip("route show proto bgp").is_empty());
}
