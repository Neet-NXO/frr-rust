use super::*;
use rib_api::wire;
use rib_api::VrfId;
use std::net::IpAddr;
use std::os::unix::net::UnixListener;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

const SOON: Duration = Duration::from_secs(5);

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn origin(area: u32) -> Origin {
    Origin { protocol: Protocol::Isis, instance: "A".into(), vrf: VrfId::DEFAULT, area }
}
fn node(n: u8, circuit: u8) -> NodeId {
    NodeId::Isis { system: [0, 0, 0, 0, 0, n], circuit }
}
fn key(from: u8, to: u8) -> LinkKey {
    LinkKey { from: node(from, 0), to: node(to, 0), local_id: 0, remote_id: 0, local: Some(ip(&format!("10.0.0.{from}"))), remote: None }
}

/// With a value for everything.
fn full() -> Topology {
    let bw = |v: f32| Some(Bandwidth(v.to_bits()));
    let srgb = vec![LabelRange { start: 16000, size: 100 }, LabelRange { start: 30000, size: 50 }];
    let n = Node {
        local: true,
        name: Some("r1".into()),
        router_v4: Some([1, 1, 1, 1].into()),
        router_v6: Some("2001:db8::1".parse().unwrap()),
        overload: true,
        attached: true,
        abr: true,
        asbr: true,
        areas: vec![vec![0x49, 0, 1]],
        srgb,
        srlb: vec![LabelRange { start: 15000, size: 1000 }],
        algorithms: vec![0, 128],
        msd: vec![(1, 8)],
        srv6: Some(0x4000),
        topologies: vec![0, 2],
    };
    let structure = Some(Structure { block: 32, node: 16, function: 16, argument: 0 });
    let l = Link {
        metric: 10,
        name: Some("up".into()),
        remote_as: Some((65001, [10, 0, 0, 2].into())),
        local: vec![ip("10.0.0.1"), ip("2001:db8:1::1")],
        remote: vec![ip("10.0.0.2")],
        te_metric: Some(20),
        admin_group: Some(0x8000_0001),
        ext_admin_group: vec![1, 0, 7],
        max_bandwidth: bw(1.25e9),
        reservable: bw(1e9),
        unreserved: Some(Unreserved([Bandwidth(5f32.to_bits()); 8])),
        delay: Some(Delay { average: 10, range: Some((5, 20)) }),
        delay_variation: Some(3),
        loss: Some(4),
        residual: bw(1.0),
        available: bw(2.0),
        used: bw(3.0),
        srlg: vec![5, 6],
        msd: vec![(2, 9)],
        adj_sids: vec![AdjSid { label: 15001, weight: 3, v6: true, backup: true, set: false, persistent: true, to: Some(node(3, 0)) }],
        end_x: vec![EndX { sid: "fc00::1".parse().unwrap(), behavior: 5, algorithm: 128, weight: 4, backup: false, set: true, persistent: false, to: None, structure }],
        topologies: vec![2],
    };
    let r = Reach {
        metric: 3,
        external: true,
        type2: true,
        nssa: true,
        forward: Some("10.0.0.9".parse().unwrap()),
        inter_area: true,
        node: true,
        tag: Some(9),
        sids: vec![
            PrefixSid { algorithm: 0, sid: Sid::Index(7), no_php: true, explicit_null: false, readvertised: true },
            PrefixSid { algorithm: 128, sid: Sid::Label(99), no_php: false, explicit_null: true, readvertised: false },
        ],
        locator: Some(Locator { algorithm: 1, metric: 2, ends: vec![End { sid: "fc00::2".parse().unwrap(), behavior: 1, structure }] }),
        topology: 2,
    };
    let mut t = Topology::default();
    t.nodes.insert(node(1, 0), n);
    t.nodes.insert(NodeId::Ospf { router: [1, 1, 1, 1].into(), network: Some([10, 0, 0, 1].into()) }, Node::default());
    t.nodes.insert(NodeId::Ospf6 { router: [1, 1, 1, 1].into(), network: Some(3) }, Node::default());
    t.links.insert(key(1, 2), l);
    t.prefixes.insert(PrefixKey { node: node(1, 0), prefix: "1.1.1.1/32".parse().unwrap() }, r);
    t
}

#[test]
fn coding() {
    let changes = full().changes_since(&Topology::default());
    assert_eq!(changes.len(), 5);
    let all = [Event::Update { origin: origin(2), changes }, Event::Gone(origin(1)), Event::Closed];
    for e in all {
        let mut b = vec![];
        wire::put(&e, &mut b);
        assert_eq!(wire::get::<Event>(&b), Some(e));
        for n in 0..b.len() {
            assert_eq!(wire::get::<Event>(&b[..n]), None, "{n}");
        }
    }
}

#[test]
fn differences() {
    let (old, mut new) = (full(), full());
    new.nodes.remove(&NodeId::Ospf6 { router: [1, 1, 1, 1].into(), network: Some(3) });
    new.nodes.get_mut(&node(1, 0)).unwrap().overload = false;
    new.links.insert(key(2, 1), Link::default());
    new.prefixes.clear();
    let c = new.changes_since(&old);
    assert_eq!(c.len(), 4, "{c:?}");
    let mut t = old.clone();
    t.apply(c);
    assert_eq!(t, new);
    assert!(new.changes_since(&t).is_empty());
}

#[test]
fn labels_and_links() {
    let mut t = full();
    let n = &t.nodes[&node(1, 0)];
    assert_eq!([0, 99, 100, 149, 150].map(|i| n.label(i)), [Some(16000), Some(16099), Some(30000), Some(30049), None]);
    assert_eq!([15999, 16000, 16100, 30000, 30049, 30050].map(|l| n.index(l)), [None, Some(0), None, Some(100), Some(149), None]);
    assert_eq!(t.local(), Some(node(1, 0)));
    t.links.insert(key(2, 1), Link::default());
    t.links.insert(key(1, 3), Link::default());
    let to = |n| t.links_from(node(n, 0)).map(|l| l.0.to).collect::<Vec<_>>();
    assert_eq!((to(1), to(2), to(3)), (vec![node(2, 0), node(3, 0)], vec![node(1, 0)], vec![]));
    let names = [node(0x1f, 0), node(1, 2), NodeId::Ospf { router: [1, 2, 3, 4].into(), network: None }, NodeId::Ospf6 { router: [1, 2, 3, 4].into(), network: Some(5) }];
    assert_eq!(names.map(|n| (n.to_string(), n.is_network())), [("0000.0000.001f.00".into(), false), ("0000.0000.0001.02".into(), true), ("1.2.3.4".into(), false), ("1.2.3.4/5".into(), true)]);
}

fn follow(t: &dyn Ted) -> (Box<dyn Send + Sync>, Receiver<Event>) {
    let (tx, rx) = channel();
    (t.watch(Box::new(move |e| drop(tx.send(e)))), rx)
}

#[test]
fn only_while_it_is_wanted() {
    let (tx, wanted) = channel();
    let d = Database::new(move |w| tx.send(w).unwrap());
    d.publish(origin(1), full());
    assert!(!d.is_wanted() && lock(&d.0.state).all.is_empty());
    let (a, ra) = follow(&d);
    assert_eq!((wanted.try_recv(), ra.try_recv().is_err()), (Ok(true), true));
    // An empty one is news too, but only once.
    d.publish(origin(1), Topology::default());
    d.publish(origin(1), Topology::default());
    d.publish(origin(2), full());
    let first = |e: Event| if let Event::Update { origin, changes } = e { (origin.area, changes.len()) } else { panic!() };
    assert_eq!(ra.try_iter().map(first).collect::<Vec<_>>(), [(1, 0), (2, 5)]);
    let (b, rb) = follow(&d);
    assert_eq!(rb.try_iter().map(first).collect::<Vec<_>>(), [(1, 0), (2, 5)]);
    d.withdraw(&origin(1));
    d.withdraw(&origin(1));
    assert_eq!(ra.try_iter().collect::<Vec<_>>(), [Event::Gone(origin(1))]);
    drop(a);
    assert!(wanted.try_recv().is_err());
    drop(b);
    assert_eq!(wanted.try_recv(), Ok(false));
    assert!(lock(&d.0.state).all.is_empty());
}

/// Collect until it looks like this.
fn until(v: &mut View, r: &Receiver<(Protocol, Event)>, f: impl Fn(&View) -> bool) {
    while !f(v) {
        let (p, e) = r.recv_timeout(SOON).unwrap();
        v.handle(p, e);
    }
}

#[test]
fn from_other_processes() {
    let path = std::env::temp_dir().join(format!("ted-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let (d, other) = (Database::new(|_| ()), Database::new(|_| ()));
    let server = |l: &UnixListener| ipc::serve(l.try_clone().unwrap(), Arc::new(d.clone()), Arc::new(|| {})).unwrap();
    let s = server(&listener);

    let services = Services::default();
    let (tx, rx) = channel();
    let w = watch_and_keep(&services, &Protocol::ALL, Duration::from_millis(200), &View::default(), move |p, e| drop(tx.send((p, e))));
    let mut v = View::default();
    let isis = services.provide(Arc::new(Provider::<ISIS>(ipc::remote(&path))));
    let _ospf = services.provide(Arc::new(Provider::<OSPF>(Arc::new(other.clone()))));
    while !d.is_wanted() {
        std::thread::yield_now();
    }
    let from = Origin { protocol: Protocol::Ospf, instance: String::new(), ..origin(0) };
    d.publish(origin(1), full());
    d.publish(origin(2), Topology::default());
    other.publish(from.clone(), full());
    until(&mut v, &rx, |v| v.0.len() == 3);
    assert_eq!((&v.0[&origin(1)], &v.0[&from]), (&full(), &full()));
    let mut t = full();
    t.links.clear();
    d.publish(origin(1), t.clone());
    d.withdraw(&origin(2));
    until(&mut v, &rx, |v| v.0.len() == 2);
    assert_eq!(v.0[&origin(1)], t);

    // The connection ends and comes back. What the other one has stays.
    drop(s);
    until(&mut v, &rx, |v| v.0.len() == 1);
    assert!(v.0.contains_key(&from) && !d.is_wanted());
    let s = server(&listener);
    while !d.is_wanted() {
        std::thread::yield_now();
    }
    d.publish(origin(2), full());
    until(&mut v, &rx, |v| v.0.len() == 2);
    // The protocol ends while nobody answers at the socket.
    drop(s);
    until(&mut v, &rx, |v| v.0.len() == 1);
    std::thread::sleep(Duration::from_millis(600));
    drop(isis);
    drop(w);
    assert!(!other.is_wanted());
    let _ = std::fs::remove_file(&path);
}

/// These are what a process of the last release sends and understands. An encoding that is not
/// the same as in `events.hex` breaks upgrades: add variants at the end instead.
#[test]
fn encoding() {
    let mut some = Topology::default();
    some.links.insert(key(1, 2), Link::default());
    some.prefixes.insert(PrefixKey { node: node(2, 0), prefix: "2001:db8::/32".parse().unwrap() }, Reach::default());
    let mut all = vec![];
    for t in [full(), some] {
        all.push(Event::Update { origin: origin(2), changes: t.changes_since(&Topology::default()) });
        all.push(Event::Update { origin: origin(1), changes: Topology::default().changes_since(&t) });
    }
    let origins = Protocol::ALL.iter().map(|p| Origin { protocol: *p, vrf: VrfId(300), ..origin(1 << 31) });
    all.extend(origins.map(Event::Gone));
    all.push(Event::Closed);
    wire::golden(concat!(env!("CARGO_MANIFEST_DIR"), "/src/events.hex"), &all);
}

/// How long users wait for one that does not come, and for one that has nothing to say yet.
#[test]
fn nobody_comes() {
    let services = Services::default();
    let (tx, rx) = channel();
    let _w = watch(&services, &[Protocol::Isis], move |_, e| drop(tx.send(e)));
    let provide = |d: &Database| services.provide(Arc::new(Provider::<ISIS>(Arc::new(d.clone()))));
    let quiet = || assert!(rx.recv_timeout(Duration::from_millis(1500)).is_err());
    let one = Database::new(|_| ());
    let service = provide(&one);
    one.publish(origin(1), full());
    assert!(matches!(rx.recv_timeout(SOON).unwrap(), Event::Update { .. }));
    drop(service);
    quiet();
    let service = provide(&Database::new(|_| ()));
    (0..3).for_each(|_| quiet());
    drop(service);
    quiet();
    assert_eq!(rx.recv_timeout(SOON).unwrap(), Event::Closed);
}

/// Users of a protocol whose process is replaced, starts again, or goes.
#[test]
fn another_process() {
    let services = Services::default();
    let (tx, rx) = channel();
    let w = watch_and_keep(&services, &[Protocol::Isis], Duration::from_millis(700), &View::default(), move |_, e| drop(tx.send(e)));
    let provide = |d: &Database| services.provide(Arc::new(Provider::<ISIS>(Arc::new(d.clone()))));
    let quiet = || assert_eq!(rx.recv_timeout(Duration::from_millis(100)), Err(std::sync::mpsc::RecvTimeoutError::Timeout));
    let one = Database::new(|_| ());
    let service = provide(&one);
    one.publish(origin(1), full());
    one.publish(origin(2), full());
    let mut v = View::default();
    let see = |v: &mut View, n| (0..n).for_each(|_| v.handle(Protocol::Isis, rx.recv_timeout(SOON).unwrap()));
    see(&mut v, 2);
    let before = v.clone();

    // The next one knows the same, and tells it a bit later.
    drop(service);
    let two = Database::new(|_| ());
    let service = provide(&two);
    quiet();
    two.publish(origin(2), full());
    let mut t = full();
    t.links.insert(key(5, 6), Link::default());
    two.publish(origin(1), t.clone());
    // Only what is new comes, and later nothing more.
    let changes = vec![Change::Link(key(5, 6), Some(Link::default()))];
    assert_eq!(rx.recv_timeout(SOON).unwrap(), Event::Update { origin: origin(1), changes: changes.clone() });
    assert!(rx.recv_timeout(Duration::from_millis(1000)).is_err());

    // This one has forgotten everything, but learns most of it again.
    drop(service);
    let three = Database::new(|_| ());
    let service = provide(&three);
    let mut less = Topology::default();
    less.nodes.insert(node(1, 0), t.nodes[&node(1, 0)].clone());
    three.publish(origin(1), less.clone());
    quiet();
    less.links = t.links.clone();
    three.publish(origin(1), less.clone());
    quiet();
    // What it takes back itself is gone at once.
    less.links.remove(&key(5, 6));
    three.publish(origin(1), less.clone());
    assert_eq!(rx.recv_timeout(Duration::from_millis(100)).unwrap(), Event::Update { origin: origin(1), changes: vec![Change::Link(key(5, 6), None)] });
    v.handle(Protocol::Isis, Event::Update { origin: origin(1), changes });
    v.handle(Protocol::Isis, Event::Update { origin: origin(1), changes: vec![Change::Link(key(5, 6), None)] });
    assert_eq!(v, before);
    // The rest does not come.
    see(&mut v, 2);
    assert_eq!(v.0, [(origin(1), less.clone())].into());

    // Nobody comes again; or somebody, but not in time for all of it.
    drop(service);
    quiet();
    assert_eq!(rx.recv_timeout(SOON).unwrap(), Event::Closed);
    let service = provide(&one);
    one.publish(origin(1), Topology::default());
    assert_eq!(rx.recv_timeout(SOON).unwrap(), Event::Update { origin: origin(1), changes: vec![] });
    one.withdraw(&origin(1));
    assert_eq!(rx.recv_timeout(SOON).unwrap(), Event::Gone(origin(1)));
    one.publish(origin(2), less);
    see(&mut v, 1);
    drop((service, w));
    assert!(rx.recv_timeout(Duration::from_millis(1000)).is_err());
}

/// The user is another process, which has got what the last one knew.
#[test]
fn another_user() {
    let services = Services::default();
    let d = Database::new(|_| ());
    let _service = services.provide(Arc::new(Provider::<ISIS>(Arc::new(d.clone()))));
    let mut t = full();
    t.links.insert(key(5, 6), Link::default());
    let known = View(BTreeMap::from([(origin(1), t.clone()), (origin(2), full())]));
    let (tx, rx) = channel();
    let _w = watch_and_keep(&services, &[Protocol::Isis], Duration::from_millis(500), &known, move |_, e| drop(tx.send(e)));
    d.publish(origin(1), full());
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    d.publish(origin(3), full());
    let mut v = known.clone();
    let mut see = |n| (0..n).for_each(|_| v.handle(Protocol::Isis, rx.recv_timeout(SOON).unwrap()));
    see(3);
    assert_eq!(v, View(BTreeMap::from([(origin(1), full()), (origin(3), full())])));
}
