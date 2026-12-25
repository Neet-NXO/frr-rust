//! Segment routing, traffic engineering and router information.
mod common;
use common::Net;
use ospf::lsa::v2;
use rib_api::Encap;

/// `more` is for the interfaces, `router` for `router ospf`.
fn conf(i: usize, ifs: &[&str], more: &str, router: &str) -> String {
    let mut s = format!("interface lo\n ip ospf area 0\n{more}");
    for f in ifs {
        let (name, how) = f.split_once(':').unwrap_or((f, ""));
        s += &format!("interface {name}\n ip ospf area 0\n");
        if !how.is_empty() {
            s += &format!(" ip ospf network {how}\n");
        }
    }
    s + &format!("router ospf\n ospf router-id 10.0.0.{i}\n capability opaque\n{router}")
}

fn segments(i: usize) -> String {
    let how = ["", " no-php-flag", " explicit-null", ""][i - 1];
    // Another block on one of them.
    let block = if i == 2 { " segment-routing global-block 20000 20999\n" } else { "" };
    format!(" segment-routing on\n{block} segment-routing prefix 10.0.0.{i}/32 index {i}{how}\n")
}

/// Four routers in a row: two LANs and a point-to-point link.
fn row(more: impl Fn(usize) -> (String, String)) -> Net {
    let mut net = Net::new(false);
    for i in 1..=4 {
        let (ifs, router) = more(i);
        let r = net.router(&conf(i, &["left", if i == 3 { "right:point-to-point" } else { "right" }], &ifs, &router));
        if i == 4 {
            net.configure(r, &conf(i, &["left:point-to-point"], &ifs, &router));
        }
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32")]);
    }
    for i in 1..4 {
        let (a, b) = (format!("10.1.{i}.1/24"), format!("10.1.{i}.2/24"));
        net.link(&[(i - 1, "right", &a), (i, "left", &b)]);
    }
    net
}

fn encap(net: &Net, i: usize, p: &str) -> Vec<u32> {
    match net.nodes[i].fib[&p.parse().unwrap()].group.nexthops()[0].encap {
        Encap::Mpls(l) => l.as_slice().to_vec(),
        _ => vec![],
    }
}

/// Descriptions of the opaque LSAs of a kind, in area 0 or in the AS.
fn opaque(net: &Net, i: usize, area: bool, kind: u32) -> Vec<String> {
    let e = &net.nodes[i].e;
    let db = if area { &e.areas[&0].db } else { &e.as_db };
    let t = if area { v2::OPAQUE_AREA } else { v2::OPAQUE_AS };
    db.of(t).filter(|(k, l)| k.id >> 24 == kind && !l.max_aged(net.now)).map(|(k, l)| ospf::opaque::describe(k, l.body()).0).collect()
}

#[test]
fn segment_routing() {
    let mut net = row(|i| (String::new(), segments(i)));
    net.run(120_000);
    // Swapped to the block of the next router, and popped before the last.
    assert_eq!([net.trace(0, 16004), net.trace(3, 16001)], ["2 3 4 ip", "3 2 1 ip"]);
    // Not before one that wants the label itself.
    assert_eq!(net.trace(3, 16002), "3 2 ip");
    assert!(net.nodes[1].labels.contains_key(&20002) && !net.nodes[2].labels.contains_key(&16003));
    assert_eq!([encap(&net, 0, "10.0.0.4/32"), encap(&net, 0, "10.0.0.2/32"), encap(&net, 3, "10.0.0.3/32")], [vec![20004], vec![20002], vec![0]]);
    assert_eq!([encap(&net, 2, "10.0.0.4/32"), encap(&net, 0, "10.1.3.0/24")], [[0u32; 0], [0; 0]]);
    let sids = |net: &Net, i: usize| net.nodes[i].labels.keys().filter(|l| **l < 16000).map(|l| net.trace(i, *l)).collect::<std::collections::BTreeSet<_>>();
    assert_eq!([sids(&net, 0), sids(&net, 1), sids(&net, 2), sids(&net, 3)], [["2 ip"].map(String::from).into(), ["1 ip", "3 ip"].map(String::from).into(), ["2 ip", "4 ip"].map(String::from).into(), ["3 ip"].map(String::from).into()]);
    // Everybody knows all links.
    assert_eq!((opaque(&net, 0, true, 7).len(), opaque(&net, 0, true, 8).len(), opaque(&net, 0, true, 4).len()), (4, 6, 4));
    let e = &net.nodes[0].e;
    let db = ospf::sr::show(e, &[], false).unwrap();
    assert!(db.contains("SR-Node: 10.0.0.2\tSRGB: [20000/20999]\tSRLB: [15000/15999]\tAlgo.(s): SPF\n"), "{db}");
    assert!(db.contains("       10.0.0.4/32         SR Pfx (idx 4)    Swap(16004, 20004)      right         10.1.1.2\n"), "{db}");

    net.set_up(2, false, false);
    net.run(20_000);
    assert_eq!((net.trace(0, 16004), sids(&net, 2).len()), ("lost 16004".to_string(), 1));
    net.set_up(2, true, false);
    net.run(100_000);
    assert_eq!(net.trace(0, 16004), "2 3 4 ip");
    // Other indices, without a change of any route.
    net.configure(3, &conf(4, &["left:point-to-point"], "", " segment-routing on\n segment-routing prefix 10.0.0.4/32 index 44\n"));
    net.run(20_000);
    assert_eq!((net.trace(0, 16044), net.trace(0, 16004), encap(&net, 0, "10.0.0.4/32")), ("2 3 4 ip".into(), "lost 16004".into(), vec![20044]));
    net.configure(0, &conf(1, &["right"], "", ""));
    net.run(20_000);
    assert!(net.nodes[0].labels.is_empty());
    assert!(net.nodes[0].fib.values().all(|a| a.group.nexthops().iter().all(|h| h.encap == Encap::None)));
    assert_eq!((net.trace(3, 16001), opaque(&net, 3, true, 4).len()), ("lost 16001".to_string(), 3));
}

#[test]
fn several_neighbours_on_a_network() {
    let mut net = Net::new(false);
    for i in 1..=4 {
        let r = net.router(&conf(i, &["eth"], "", &segments(i)));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32")]);
    }
    let a: Vec<String> = (1..=4).map(|i| format!("10.1.0.{i}/24")).collect();
    net.link(&a.iter().enumerate().map(|(i, a)| (i, "eth", a.as_str())).collect::<Vec<_>>());
    net.run(120_000);
    // Two of them are adjacent to all, and the other two only to those.
    let mut sids: Vec<usize> = net.nodes.iter().map(|n| n.labels.keys().filter(|l| **l < 16000).count()).collect();
    sids.sort();
    assert_eq!(sids, [2, 2, 3, 3]);
    let all = opaque(&net, 0, true, 8);
    assert_eq!(all.len(), 4);
    assert_eq!(all.iter().map(|x| x.matches("  LAN-Adj-SID Sub-TLV: Length 11\n\tFlags: 0x60\n").count()).sum::<usize>(), 7);
    assert_eq!(all.iter().map(|x| x.matches("  Adj-SID Sub-TLV: Length 7\n").count()).sum::<usize>(), 3);
}

#[test]
fn restart_keeps_labels() {
    let gr = |i| format!("{} graceful-restart\n graceful-restart helper enable\n", segments(i));
    let mut net = row(|i| (String::new(), gr(i)));
    net.run(120_000);
    let before = net.nodes[1].labels.clone();
    net.restart(1, true, 5000);
    net.nodes[1].labels.clear();
    net.run(200_000);
    assert_eq!((net.nodes[1].labels.keys().collect::<Vec<_>>(), net.trace(0, 16004)), (before.keys().collect(), "2 3 4 ip".to_string()));
}

/// Neighbors that are there already get opaque LSAs as soon as we have some.
#[test]
fn opaque_later() {
    let mut net = row(|i| (String::new(), segments(i)));
    let c = net.nodes[1].conf.clone();
    net.configure(1, &c.replace(" capability opaque\n", ""));
    net.run(60_000);
    let seen = |net: &Net, i: usize| net.nodes[i].e.areas[&0].db.0.keys().filter(|k| k.kind == 10 && k.adv == 0x0a000002).count();
    assert!(seen(&net, 0) == 0 && seen(&net, 1) == 0 && net.state(1).iter().all(|n| n.1 == ospf::engine::NbrState::Full));
    net.configure(1, &c);
    net.run(20_000);
    assert!(seen(&net, 0) > 0 && seen(&net, 3) > 0);
    net.check_sync();
}

#[test]
fn traffic_engineering() {
    let params = " link-params\n  metric 77\n  max-bw 1.25e+09\n  delay 100 min 90 max 110\n  affinity red\n  affinity-mode standard\n exit-link-params\n";
    let mut net = row(|i| {
        let map = if i < 3 { format!("exit\ninterface right\n{params}exit\naffinity-map red bit-position 4\n") } else { String::new() };
        (map, format!(" mpls-te on\n mpls-te router-address 10.0.0.{i}\n router-info as\n{}", if i == 1 { " pce address 10.0.0.9\n pce domain as 65001\n" } else { "" }))
    });
    net.run(120_000);
    let l = opaque(&net, 3, true, 1);
    assert_eq!(l.len(), 2);
    for x in ["  Router-Address: 10.0.0.1\n", "  Link-Type: Multiaccess (2)\n", "Link-ID: 10.1.1.", "    #0: 10.1.1.1\n", "Metric: 77\n", "Resource class/color: 0x10\n", "  Normal Min/Max Link Delay: 90/110 (micro-sec)\n"] {
        assert!(l[0].contains(x), "{x} is not in\n{}", l[0]);
    }
    let ri = opaque(&net, 3, false, 4);
    assert_eq!(ri[0], "  Router Capabilities: 0x10000000\n  PCE Address: 10.0.0.9\n  PCE Path Scope: 0x7\n  PCE Domain AS: 65001\n  PCE Capabilities Flag: 0x166\n");
    // No neighbour, nothing to announce.
    net.set_up(0, true, true);
    net.set_up(0, false, true);
    net.run(100_000);
    assert_eq!(opaque(&net, 1, true, 1).iter().filter(|x| x.contains("#0: 10.1.1.1\n")).count(), 1);
    assert_eq!(opaque(&net, 0, true, 1).iter().filter(|x| x.contains("#0: 10.1.1.1\n")).count(), 0);
}

#[test]
fn traffic_engineering_database() {
    let params = " link-params\n  metric 77\n  max-bw 1.25e+09\n  delay 100 min 90 max 110\n  admin-grp 0x10\n exit-link-params\n";
    let mut net = row(|i| {
        let links = format!("exit\ninterface left\n{params}exit\ninterface right\n{params}exit\n");
        (links, format!("{} mpls-te on\n mpls-te router-address 10.0.0.{i}\n{}", segments(i), if i < 4 { " mpls-te export\n" } else { "" }))
    });
    net.nodes.iter_mut().for_each(|n| n.e.set_ted_wanted(true));
    net.run(120_000);
    let ted = |net: &Net, i: usize| net.nodes[i].teds[&0].clone();
    let id = |n: u8| ted_api::NodeId::Ospf { router: [10, 0, 0, n].into(), network: None };
    assert_eq!(ted(&net, 3), None);
    let (a, mut b) = (ted(&net, 0).unwrap(), ted(&net, 2).unwrap());
    assert_eq!((a.local(), b.local()), (Some(id(1)), Some(id(3))));
    b.nodes.get_mut(&id(3)).unwrap().local = false;
    b.nodes.get_mut(&id(1)).unwrap().local = true;
    assert_eq!(a, b);
    assert_eq!((a.nodes.len(), a.links.len()), (6, 10));
    let (k, l) = a.links_from(id(4)).next().unwrap();
    assert_eq!((k.to, k.local, k.remote), (id(3), Some("10.1.3.2".parse().unwrap()), Some("10.1.3.1".parse().unwrap())));
    assert_eq!((l.metric, l.te_metric, l.admin_group, l.max_bandwidth.unwrap().bytes()), (1, Some(77), Some(16), 1.25e9));
    assert_eq!((l.delay, l.adj_sids.len()), (Some(ted_api::Delay { average: 100, range: Some((90, 110)) }), 1));
    let r = &a.prefixes[&ted_api::PrefixKey { node: id(4), prefix: "10.0.0.4/32".parse().unwrap() }];
    assert_eq!((r.node, r.sids[0].sid), (true, ted_api::Sid::Index(4)));
    let n = &a.nodes[&id(2)];
    assert_eq!((n.router_v4, n.label(3), n.algorithms.clone()), (Some("10.0.0.2".parse().unwrap()), Some(20003), vec![0]));

    let show = |net: &Net, w: &str| ospf::te::show(&net.nodes[0].e, &w.split(' ').collect::<Vec<_>>(), w.contains("json")).unwrap();
    let db = show(&net, "mpls-te database");
    assert!(db.contains("Total: 4 Vertices, 6 Edges, 6 Subnets") && db.contains("10.0.0.3\tOrigin: OSPFv2\tStatus: Sync\n\t2 Outgoing Edges, 1 Incoming Edges, 2 Subnets\n"), "{db}");
    assert!(show(&net, "mpls-te database vertex adv-router 10.0.0.4 verbose").contains("    Type: Standard\n"));
    assert!(show(&net, "mpls-te database vertex adv-router 10.0.0.9").starts_with("No vertex found"));
    net.set_up(2, false, false);
    net.run(10_000);
    assert_eq!(ted(&net, 0).unwrap().links_from(id(3)).count(), 1);
}

/// Version 3 gives what it has without being told to.
#[test]
fn database_of_version_3() {
    let mut net = Net::new(true);
    for i in 1..=3 {
        let r = net.router(&format!("interface lo\n ipv6 ospf6 area 0\ninterface eth0\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 10.0.0.{i}\n"));
        net.iface(r, "lo", &[&format!("2001:db8::{i}/128")]);
    }
    let a: Vec<String> = (1..=3).map(|i| format!("2001:db8:1::{i}/64")).collect();
    net.link(&a.iter().enumerate().map(|(i, a)| (i, "eth0", a.as_str())).collect::<Vec<_>>());
    net.nodes[0].e.set_ted_wanted(true);
    net.run(120_000);
    let t = net.nodes[0].teds[&0].clone().unwrap();
    assert_eq!((t.nodes.len(), t.links.len(), t.nodes.values().filter(|n| n.overload).count()), (4, 6, 0));
    let nets: Vec<_> = t.nodes.keys().filter(|n| n.is_network()).collect();
    assert!(t.links.keys().all(|k| (k.from == *nets[0]) != (k.to == *nets[0])));
    assert!(t.prefixes.contains_key(&ted_api::PrefixKey { node: *nets[0], prefix: "2001:db8:1::/64".parse().unwrap() }));
    assert_eq!(t.prefixes.len(), 4);
}
