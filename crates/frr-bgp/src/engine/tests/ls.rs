//! BGP link state: what goes into the table, and what neighbours get.

use super::rib::start;
use super::*;
use crate::engine::ls::TedSink;
use crate::wire::ls as wls;
use rib_api::{InterfaceAddr, InterfaceInfo};
use ted_api::{Database, End, Link, LinkKey, Locator, Node, NodeId, Origin, PrefixKey, PrefixSid, Protocol, Reach, Sid, Structure, Ted, Topology};

const AF: &str = " address-family link-state link-state\n  neighbor 10.0.0.2 activate\n";

fn origin(protocol: Protocol, area: u32) -> Origin {
    Origin { protocol, instance: String::new(), vrf: VrfId::DEFAULT, area }
}

/// An engine with the database of one protocol.
fn with_ted(more: &str) -> (Net, Database) {
    let db = Database::new(|_| {});
    let (mut e, h) = Engine::new(None);
    let source = db.clone();
    let services = move |e: &mut Engine, tx: &Sender<Event>| {
        let source = source.clone();
        e.ls.set_source(Box::new(move |sink: TedSink| Box::new(source.watch(Box::new(move |x| sink(Protocol::Isis, x))))), tx.clone());
    };
    services(&mut e, &h.tx);
    let w = e.configure(&conf(&[2, 11], more)).unwrap();
    assert!(w.is_empty(), "{w:?}");
    let mut n = Net { services: Some(Box::new(services)), ..Net::of(e, h) };
    n.run();
    n.up(2);
    n.up(11);
    drain(&mut n);
    (n, db)
}

fn drain(n: &mut Net) {
    n.e.drain();
    n.run();
}

fn names(n: &Net) -> Vec<String> {
    let t = n.e.insts[0].tabs[LinkState as usize].as_ref();
    let mut v: Vec<String> = t.map_or(vec![], |t| t.t.iter().filter(|d| !t.t.paths(*d).is_empty()).map(|d| t.t.key(d).display(LinkState)).collect());
    v.sort();
    v
}

/// The attribute of a route that a neighbour got.
fn attribute(n: &Net, to: u8, name: &str) -> serde_json::Value {
    let a = &n.sims[&to].adj[name];
    let h = a.split("other=29:").nth(1).unwrap_or("").split(' ').next().unwrap();
    let raw: Vec<u8> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect();
    wls::attr_json(&raw)
}

fn system(n: u8, circuit: u8) -> NodeId {
    NodeId::Isis { system: [0, 0, 0, 0, 0, n], circuit }
}

fn topology() -> Topology {
    let mut t = Topology::default();
    let name = |s: &str| Node { name: Some(s.into()), areas: vec![vec![0x49, 0]], ..Default::default() };
    t.nodes.insert(system(1, 0), Node { srgb: vec![ted_api::LabelRange { start: 16000, size: 8000 }], topologies: vec![0, 2], ..name("r1") });
    t.nodes.insert(system(2, 0), name("r2"));
    let key = LinkKey { from: system(1, 0), to: system(2, 0), local_id: 3, remote_id: 0, local: Some(ip(1)), remote: Some(ip(2)) };
    t.links.insert(key, Link { metric: 10, te_metric: Some(7), topologies: vec![0, 2], ..Default::default() });
    let sid = PrefixSid { algorithm: 0, sid: Sid::Index(1), no_php: false, explicit_null: false, readvertised: false };
    t.prefixes.insert(PrefixKey { node: system(1, 0), prefix: "1.1.1.1/32".parse().unwrap() }, Reach { metric: 5, node: true, sids: vec![sid], ..Default::default() });
    let end = End { sid: "fc00:1::".parse().unwrap(), behavior: 43, structure: Some(Structure { block: 32, node: 16, function: 16, argument: 0 }) };
    let locator = Locator { algorithm: 0, metric: 0, ends: vec![end] };
    t.prefixes.insert(PrefixKey { node: system(1, 0), prefix: "fc00:1::/48".parse().unwrap() }, Reach { locator: Some(locator), ..Default::default() });
    t
}

const R1: &str = "[V][L2][I0x0][N[s0000.0000.0001.00]]";
const SID: &str = "[S][L2][I0x0][N[s0000.0000.0001.00]][S[sdfc00:1::]]";

#[test]
fn a_database_becomes_routes() {
    let (mut n, db) = with_ted(AF);
    assert!(db.is_wanted());
    let o = origin(Protocol::Isis, 2);
    db.publish(o.clone(), topology());
    drain(&mut n);
    let link = "[E][L2][I0x0][N[s0000.0000.0001.00]][R[s0000.0000.0002.00]][L[l3/0][i10.0.0.1][n10.0.0.2]]";
    let all = vec![
        link.replace("[n10.0.0.2]", "[n10.0.0.2][t0x0002]"),
        link.to_string(),
        SID.into(),
        "[T][L2][I0x0][N[s0000.0000.0001.00]][P[p1.1.1.1/32]]".into(),
        "[T][L2][I0x0][N[s0000.0000.0001.00]][P[pfc00:1::/48]]".into(),
        R1.into(),
        "[V][L2][I0x0][N[s0000.0000.0002.00]]".into(),
    ];
    assert_eq!(names(&n), all);
    // Only the neighbour with this family gets them, with us as next hop.
    assert_eq!(n.sims[&2].adj.keys().cloned().collect::<Vec<_>>(), all);
    assert!(n.sims[&2].adj[R1].starts_with("nh=10.0.0.1 path= origin=2 lp=100"), "{}", n.sims[&2].adj[R1]);
    assert!(n.sims[&11].adj.is_empty());
    let j = attribute(&n, 2, R1);
    assert_eq!((&j["nodeName"], &j["isisAreaId"], &j["srCapabilities"]["lowerBound"], j["multiTopologyIds"].to_string()), (&"r1".into(), &"49.00".into(), &16000.into(), "[0,2]".into()));
    let j = attribute(&n, 2, link);
    assert_eq!((&j["igpMetric"], &j["teMetric"]), (&10.into(), &7.into()));
    assert_eq!(attribute(&n, 2, &all[3])["prefixSid"]["sid"], 1);
    assert_eq!(attribute(&n, 2, SID)["srv6EndpointBehavior"]["behavior"], "0x2b");

    let o1 = n.cmd("show bgp link-state link-state");
    assert!(o1.contains("Prefix codes:") && o1.contains(link) && o1.contains("Displayed 7 routes"), "{o1}");
    let o1 = n.cmd(&format!("show bgp link-state link-state {link}"));
    for s in ["NLRI Type: Link\nProtocol: ISIS L2\nIdentifier: 0x0\n", "\tNeighbor Interface Address IPv4: 10.0.0.2\n", "      Link-state: metric: 10, TE Default Metric: 7\n"] {
        assert!(o1.contains(s), "{o1}");
    }
    let j: serde_json::Value = serde_json::from_str(&n.cmd(&format!("show bgp link-state link-state {R1} json"))).unwrap();
    assert_eq!((&j["nlri"]["nlriType"], &j["paths"][0]["linkStateAttrs"]["nodeName"]), (&"node".into(), &"r1".into()));
    assert_eq!(n.cmd("show bgp link-state link-state [V]"), "% BGP-LS NLRI not found\n");

    // Only what changes is sent again.
    n.sims.get_mut(&2).unwrap().log.clear();
    let mut t = topology();
    t.links.values_mut().for_each(|l| l.topologies.clear());
    t.nodes.remove(&system(2, 0));
    db.publish(o.clone(), t.clone());
    drain(&mut n);
    assert_eq!(n.sims[&2].log.len(), 3 - 1, "{:?}", n.sims[&2].log);
    assert_eq!(names(&n).len(), 5);
    // The same from another level has another name.
    db.publish(origin(Protocol::Isis, 1), t);
    drain(&mut n);
    assert_eq!(names(&n).len(), 10);
    db.withdraw(&o);
    drain(&mut n);
    assert!(names(&n).len() == 5 && names(&n).iter().all(|n| n.contains("[L1]")));
    // Nobody wants them any more.
    n.conf("router bgp 65000\n address-family link-state link-state\n  no neighbor 10.0.0.2 activate\n");
    drain(&mut n);
    assert!(!db.is_wanted() && names(&n).is_empty());
    n.finish();
}

#[test]
fn names_of_ospf() {
    let (mut n, db) = with_ted(AF);
    let me = NodeId::Ospf { router: [1, 1, 1, 1].into(), network: None };
    let net = NodeId::Ospf { router: [2, 2, 2, 2].into(), network: Some([10, 0, 0, 2].into()) };
    let mut t = Topology::default();
    t.nodes.insert(me, Node { abr: true, ..Default::default() });
    t.nodes.insert(net, Node::default());
    t.links.insert(LinkKey { from: me, to: net, local_id: 0, remote_id: 0, local: Some(ip(1)), remote: None }, Link { metric: 1, ..Default::default() });
    t.prefixes.insert(PrefixKey { node: me, prefix: "9.0.0.0/8".parse().unwrap() }, Reach { metric: 20, external: true, type2: true, ..Default::default() });
    db.publish(origin(Protocol::Ospf, 1), t);
    drain(&mut n);
    assert_eq!(
        names(&n),
        [
            "[E][O][I0x0][N[r1.1.1.1]][R[r2.2.2.2:10.0.0.2]][L[i10.0.0.1]]",
            "[T][O][I0x0][N[r1.1.1.1]][P[p9.0.0.0/8]]",
            "[V][O][I0x0][N[r1.1.1.1]]",
            "[V][O][I0x0][N[r2.2.2.2:10.0.0.2]]",
        ]
    );
    let o = n.cmd("show bgp link-state link-state [T][O][I0x0][N[r1.1.1.1]][P[p9.0.0.0/8]]");
    assert!(o.contains("\tArea ID: 0.0.0.1\n") && o.contains("\tOSPF Route Type: External Type 2\n"), "{o}");
    n.finish();
}

#[test]
fn what_bgp_knows() {
    let fabric = format!("{AF} exit-address-family\n");
    let (mut n, _m) = start(&[2, 11], &fabric);
    let eth = InterfaceInfo {
        ifindex: 7, name: "eth0".into(), vrf: VrfId::DEFAULT, mtu: 1500, mac: vec![], kind: String::new(), parent: 0, speed: None, broadcast: true, pointopoint: false,
        multicast: true, loopback: false, admin_up: true, oper_up: true, addrs: vec![InterfaceAddr { addr: ip(1), len: 24, peer: None }],
    };
    n.e.handle(Event::Rib(RibEvent::Interface(eth)));
    n.run();
    n.send(2, "30.0.0.0/8", "path=");
    n.send(11, "20.0.0.0/8", "path=65011");
    assert!(names(&n).is_empty());
    n.conf("hostname leaf\nrouter bgp 65000\n neighbor 10.0.0.11 local-link-id 5\n neighbor 10.0.0.11 remote-link-id 6\n address-family link-state link-state\n  distribute bgp-fabric-link-state instance-id 9\n");
    assert_eq!(n.sims[&11].closed, None);
    let has = |n: &Net, s: &str| names(n).iter().any(|x| x == s);
    let me = "[B][I0x9][N[c65000][q10.0.0.1]]";
    assert!(has(&n, &format!("[V]{me}")));
    assert!(has(&n, &format!("[E]{me}[R[c65011][q10.0.0.11]][L[l5/6][i10.0.0.1][n10.0.0.11]]")), "{:#?}", names(&n));
    assert!(has(&n, &format!("[T]{me}[P[p20.0.0.0/8]][br0x03]")));
    assert!(has(&n, &format!("[T]{me}[P[p30.0.0.0/8]][br0x04]")));
    assert_eq!(attribute(&n, 2, &format!("[V]{me}"))["nodeName"], "leaf");
    assert!(n.e.tree.to_text().contains("  distribute bgp-fabric-link-state instance-id 9\n"));

    // Routes come and go.
    n.send(11, "30.0.0.0/8", "path=65011");
    assert!(has(&n, &format!("[T]{me}[P[p30.0.0.0/8]][br0x03]")) && has(&n, &format!("[T]{me}[P[p30.0.0.0/8]][br0x04]")));
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  network 40.0.0.0/8\n");
    n.down(11, Down::Lost("test"));
    assert!(!names(&n).iter().any(|x| x.contains("br0x03") || x.contains("65011")), "{:#?}", names(&n));
    // Another number: all new.
    n.conf("router bgp 65000\n address-family link-state link-state\n  distribute bgp-fabric-link-state\n");
    assert!(names(&n).len() > 1 && names(&n).iter().all(|x| x.contains("[I0x0]")), "{:#?}", names(&n));
    n.conf("router bgp 65000\n address-family link-state link-state\n  no distribute bgp-fabric-link-state\n");
    assert!(names(&n).is_empty() && n.sims[&2].adj.keys().all(|k| !k.starts_with('[')));
    n.finish();
}

/// What others know is passed on as it is; without its attribute if that is broken.
#[test]
fn routes_of_others() {
    let (mut n, _m) = start(&[2, 11], " address-family link-state link-state\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.11 activate\n");
    let node = wls::Node { igp: Some(vec![0, 0, 0, 0, 0, 1]), ..Default::default() };
    let raw = wls::Nlri { protocol: wls::ISIS_L2, instance: 0, node, part: wls::Part::Node }.encode();
    for (tail, name) in [(&[][..], "r9".into()), (&[4, 2, 0, 9, 1][..], serde_json::Value::Null)] {
        let mut v = vec![];
        wls::put(&mut v, wls::NODE_NAME, b"r9");
        v.extend(tail);
        let mut a = attrs(11, true, "path=65011");
        a.edit_extra(|x| x.other.push((0x80, attr::LINK_STATE, crate::blob::Blob::new(&v))));
        let d = n.encode(11, LinkState, &[Nlri { key: Key::Raw(raw.clone().into()), path_id: 0, label: 0 }], Some(&a));
        n.feed(11, &d);
        n.run();
        assert_eq!(attribute(&n, 2, R1)["nodeName"], name);
    }
    n.finish();
}

#[test]
fn static_segments() {
    let v6 = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap();
    let (mut n, m) = start(&[2], AF);
    n.conf("router bgp 65000\n neighbor 2001:db8::3 remote-as 65003\n address-family link-state link-state\n  distribute bgp-fabric-link-state\n");
    assert!(m.sub.lock().unwrap().as_ref().unwrap().static_sids);
    let eth = InterfaceInfo {
        ifindex: 7, name: "eth0".into(), vrf: VrfId::DEFAULT, mtu: 1500, mac: vec![], kind: String::new(), parent: 0, speed: None, broadcast: true, pointopoint: false,
        multicast: true, loopback: false, admin_up: true, oper_up: true, addrs: vec![InterfaceAddr { addr: v6("2001:db8::1").into(), len: 64, peer: None }],
    };
    n.e.handle(Event::Rib(RibEvent::Interface(eth)));
    n.run();
    let id = n.e.by_addr[&(0, v6("2001:db8::3").into())];
    n.up_on(13, id, SocketAddr::new(v6("2001:db8::1").into(), 179), SocketAddr::new(v6("2001:db8::3").into(), 30000), |o| o.asn = 65003);
    n.run();
    let locator = rib_api::Locator { name: "MAIN".into(), prefix: "fc00:0:1::/48".parse().unwrap(), block_len: 32, node_len: 16, func_len: 16, usid: true, psp: false };
    let sid = |n: &mut Net, sid: &str, action| {
        let s = rib_api::StaticSid { sid: v6(sid), action, locator: Some(locator.clone()) };
        n.e.handle(Event::Rib(RibEvent::StaticSid(s)));
        n.run();
    };
    use rib_api::SidAction::*;
    sid(&mut n, "fc00:0:1::", End);
    sid(&mut n, "fc00:0:1:e001::", EndX { gateway: v6("2001:db8::3").into(), ifindex: 7 });
    sid(&mut n, "fc00:0:1:e002::", EndX { gateway: v6("fe80::3").into(), ifindex: 7 });
    // Not to this neighbour, and not about the network.
    sid(&mut n, "fc00:0:1:e003::", EndX { gateway: v6("2001:db8::4").into(), ifindex: 7 });
    sid(&mut n, "fc00:0:1:e004::", EndDt6(VrfId::DEFAULT));

    let end = "[S][ST][I0x0][N[q10.0.0.1]][S[sdfc00:0:1::]]";
    let list = names(&n);
    assert_eq!(list.iter().filter(|x| x.starts_with("[S]")).collect::<Vec<_>>(), [end]);
    let j = attribute(&n, 2, end);
    assert_eq!((&j["srv6EndpointBehavior"]["behavior"], &j["srv6SidStructure"]["lbLen"]), (&"0x2b".into(), &32.into()));
    let link = list.iter().find(|x| x.starts_with("[E]") && x.contains("2001:db8::3")).expect("a link").clone();
    let x = attribute(&n, 2, &link)["srv6EndxSids"].clone();
    let sids: Vec<_> = x.as_array().unwrap().iter().map(|s| (s["sid"].as_str().unwrap(), s["behavior"].as_str().unwrap())).collect();
    assert_eq!(sids, [("fc00:0:1:e001::", "0x34"), ("fc00:0:1:e002::", "0x34")]);

    n.e.handle(Event::Rib(RibEvent::StaticSidGone { sid: v6("fc00:0:1::") }));
    n.e.handle(Event::Rib(RibEvent::StaticSidGone { sid: v6("fc00:0:1:e001::") }));
    n.run();
    assert!(!names(&n).iter().any(|x| x == end));
    assert_eq!(attribute(&n, 2, &link)["srv6EndxSids"].as_array().unwrap().len(), 1);
    n.finish();
}

/// Another process of BGP hears everything again: what has not changed stays with the neighbours.
#[test]
fn a_database_is_told_again() {
    let sink: Arc<Mutex<Option<TedSink>>> = Default::default();
    let (mut e, h) = Engine::new(None);
    let to = sink.clone();
    let services = move |e: &mut Engine, tx: &Sender<Event>| {
        let to = to.clone();
        let watch = move |s| -> Box<dyn std::any::Any + Send> {
            *to.lock().unwrap() = Some(s);
            Box::new(())
        };
        e.ls.set_source(Box::new(watch), tx.clone());
    };
    services(&mut e, &h.tx);
    e.configure(&conf(&[2], AF)).unwrap();
    let mut n = Net { replace: false, services: Some(Box::new(services)), ..Net::of(e, h) };
    n.run();
    n.up(2);
    let o = origin(Protocol::Isis, 2);
    let all = |t: &Topology| ted_api::Event::Update { origin: o.clone(), changes: t.changes_since(&Topology::default()) };
    let tell = |n: &mut Net, e| {
        sink.lock().unwrap().as_ref().unwrap()(Protocol::Isis, e);
        drain(n);
        std::mem::take(&mut n.sims.get_mut(&2).unwrap().log).len()
    };
    let mut t = topology();
    assert_eq!(tell(&mut n, all(&t)), 7);
    n.hand_over();
    assert_eq!(tell(&mut n, all(&t)), 0);
    // There is something new meanwhile.
    n.hand_over();
    t.nodes.remove(&system(2, 0));
    assert_eq!(tell(&mut n, all(&t)), 1);
    assert_eq!(names(&n).len(), 6);
    // Later changes add to it.
    let change = ted_api::Change::Node(system(3, 0), Some(Node::default()));
    assert_eq!(tell(&mut n, ted_api::Event::Update { origin: o.clone(), changes: vec![change] }), 1);
    assert_eq!(names(&n).len(), 7);
    n.hand_over();
    assert_eq!(tell(&mut n, ted_api::Event::Closed), 7);
    assert!(names(&n).is_empty());
    n.finish();
}
