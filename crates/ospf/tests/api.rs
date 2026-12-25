//! The OSPF API: with a server without connections in virtual time, and with real ones.
mod common;
use common::*;
use ospf::api::net::{Client, Did, Error, Listener, News};
use ospf::api::*;
use ospf::lsa::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::channel;
use std::time::Duration;

const CONF: &str = "router ospf\n capability opaque\n network 10.0.0.0/8 area 0\n";

/// r1 - r2 - r3
fn row() -> Net {
    let mut net = Net::new(false);
    for i in 0..3 {
        net.router(CONF);
        net.iface(i, "lo", &[&format!("10.9.0.{}/32", i + 1)]);
    }
    net.link(&[(0, "e0", "10.0.1.1/24"), (1, "e0", "10.0.1.2/24")]);
    net.link(&[(1, "e1", "10.0.2.2/24"), (2, "e0", "10.0.2.3/24")]);
    net
}

fn ask(net: &mut Net, client: u32, kind: u8, body: &[u8]) -> (i8, Vec<News>) {
    let n = &mut net.nodes[0];
    n.e.now = net.now;
    n.api.out.clear();
    n.api.request(client, kind, 7, body, Some(&mut n.e));
    let news = heard(net, client);
    let r = net.nodes[0].api.out.iter().find(|m| m.answer).map(|m| m.msg.clone()).unwrap();
    assert_eq!((r.len(), r[1], r[7]), (12, REPLY, 7));
    (r[8] as i8, news)
}

fn heard(net: &Net, client: u32) -> Vec<News> {
    let mine = net.nodes[0].api.out.iter().filter(|m| m.client == client && !m.answer);
    mine.map(|m| split(&m.msg).unwrap().map(|(k, _, b, _)| News::parse(k, b).unwrap()).unwrap()).collect()
}

fn originate(at: [u8; 4], area: [u8; 4], kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    [&at[..], &area, &build(false, LsaKey { kind: kind as u16, id, adv: 0 }, 0, 0, 0, body)].concat()
}

fn at(net: &Net, i: usize, kind: u16, id: u32) -> Option<Vec<u8>> {
    let e = &net.nodes[i].e;
    let k = LsaKey { kind, id, adv: 0x01010101 };
    let links = e.ifs.values().map(|f| &f.db);
    let mut l = e.areas.values().map(|a| &a.db).chain(links).chain([&e.as_db]).filter_map(|d| d.get(&k));
    l.next().filter(|l| !l.max_aged(net.now)).map(|l| l.body().to_vec())
}

#[test]
fn clients() {
    let mut net = row();
    let n = &mut net.nodes[0];
    n.api.open(1);
    n.api.open(2);
    n.api.engine(Some(&mut n.e), true);
    assert_eq!(ask(&mut net, 1, REGISTER_EVENT, &[0xff, 0xff, 2, 0]), (OK, vec![]));
    net.nodes[0].api.out.clear();
    net.run(60_000);
    // Everything that has happened, for all; LSAs for those who asked.
    let all = heard(&net, 1);
    let me = Ipv4Addr::new(10, 0, 1, 1);
    let r = |n: u8| Ipv4Addr::from([n; 4]);
    assert!(all.contains(&News::Ism { addr: me, area: r(0), state: 6 }) || all.contains(&News::Ism { addr: me, area: r(0), state: 7 }), "{all:?}");
    assert!(all.contains(&News::Nsm { addr: me, nbr: Ipv4Addr::new(10, 0, 1, 2), rid: r(2), state: 9 }), "{all:?}");
    let up: Vec<_> = all.iter().filter_map(|n| if let News::Reachable { add, .. } = n { Some(add.clone()) } else { None }).collect::<Vec<_>>().concat();
    assert_eq!(up, [r(2), r(3)]);
    assert!(all.iter().any(|n| matches!(n, News::Lsa { gone: false, own: true, .. })) && all.iter().any(|n| matches!(n, News::Lsa { own: false, .. })));
    assert!(!heard(&net, 2).iter().any(|n| matches!(n, News::Lsa { .. })));

    // Opaque types belong to one client each, and not to us.
    let ready = |kind, at| News::Ready { kind, opaque: 200, at };
    assert_eq!(ask(&mut net, 1, REGISTER_TYPE, &[10, 200, 0, 0]), (OK, vec![ready(10, r(0))]));
    assert_eq!(ask(&mut net, 1, REGISTER_TYPE, &[9, 200, 0, 0]).1.len(), 2);
    assert_eq!(ask(&mut net, 1, REGISTER_TYPE, &[11, 200, 0, 0]), (OK, vec![ready(11, r(0))]));
    for (c, b, e) in [(2, [10, 200], IN_USE), (2, [10, 4], IN_USE), (2, [9, 3], IN_USE), (2, [5, 200], ILLEGAL_TYPE)] {
        assert_eq!(ask(&mut net, c, REGISTER_TYPE, &[b[0], b[1], 0, 0]).0, e);
    }
    assert_eq!(ask(&mut net, 2, UNREGISTER_TYPE, &[10, 200, 0, 0]).0, NOT_REGISTERED);

    // Each scope.
    let id = 200 << 24 | 5;
    let a0 = [0; 4];
    for (m, e) in [
        (originate([10, 0, 1, 1], a0, 9, id, b"link"), OK),
        (originate(a0, a0, 10, id, b"area"), OK),
        (originate(a0, a0, 11, id, b"everyone"), OK),
        (originate([10, 0, 1, 7], a0, 9, id, b"link"), NO_INTERFACE),
        (originate(a0, [1; 4], 10, id, b"area"), NO_AREA),
        (originate(a0, a0, 5, id, b"area"), ILLEGAL_TYPE),
        (originate(a0, a0, 10, 201 << 24, b"area"), NOT_REGISTERED),
        (originate(a0, a0, 10, id, b"odd"), ERROR),
        (originate(a0, a0, 10, id, b"area")[..29].to_vec(), ERROR),
        (vec![0; 6], ERROR),
    ] {
        assert_eq!(ask(&mut net, 1, ORIGINATE, &m).0, e, "{m:?}");
    }
    net.run(10_000);
    let see = |net: &Net, i| [9, 10, 11].map(|k| at(net, i, k, id).map(|b| String::from_utf8(b).unwrap()));
    let some = |s: &str| Some(s.to_string());
    assert_eq!(see(&net, 1), [some("link"), some("area"), some("everyone")]);
    assert_eq!(see(&net, 2), [None, some("area"), some("everyone")]);
    // A change, a refresh, and the database starting afresh.
    assert_eq!(ask(&mut net, 1, ORIGINATE, &originate(a0, a0, 10, id, b"news")).0, OK);
    net.run(10_000);
    assert_eq!(see(&net, 2)[1], some("news"));
    net.run(4_000_000);
    assert_eq!(see(&net, 2)[1], some("news"));
    net.nodes[0].e.reset();
    net.run(120_000);
    assert_eq!(see(&net, 2), [None, some("news"), some("everyone")]);

    // Asking for the database.
    let (e, l) = ask(&mut net, 2, SYNC_LSDB, &[0x02, 0x00, 1, 0]);
    assert!(e == OK && l.len() == 1 && matches!(&l[0], News::Lsa { own: true, data, .. } if data[20..] == *b"news"), "{l:?}");
    assert_eq!(ask(&mut net, 2, SYNC_LSDB, &[0, 1, 0, 1, 0, 0, 0, 0]).1.len(), 2);
    assert_eq!(ask(&mut net, 2, SYNC_LSDB, &[0, 1, 2, 1, 0, 0, 0, 9]).1.len(), 0);
    assert_eq!(ask(&mut net, 2, SYNC_LSDB, &[0, 1, 2, 9, 0]).0, ERROR);
    assert_eq!(ask(&mut net, 2, SYNC_REACHABLE, &[]), (OK, vec![News::Reachable { add: vec![r(2), r(3)], remove: vec![] }]));
    assert_eq!(ask(&mut net, 2, SYNC_ROUTER_ID, &[]), (OK, vec![News::RouterId(r(1))]));
    assert_eq!(ask(&mut net, 2, SYNC_ISM, &[]).1.len(), 2);
    assert_eq!(ask(&mut net, 2, SYNC_NSM, &[]).1.len(), 1);

    // Withdrawal, with and without the contents.
    let gone = |kind, flags, id: u8| [0, 0, 0, 0, kind, 200, 0, flags, 0, 0, 0, id];
    assert_eq!(ask(&mut net, 1, DELETE, &gone(10, 1, 5)).0, OK);
    assert_eq!(ask(&mut net, 1, DELETE, &gone(10, 0, 5)).0, NO_LSA);
    assert_eq!(ask(&mut net, 1, DELETE, &gone(10, 0, 6)).0, NO_LSA);
    assert_eq!(ask(&mut net, 2, DELETE, &gone(11, 0, 5)).0, NOT_REGISTERED);
    net.run(10_000);
    assert!(heard(&net, 1).iter().any(|n| matches!(n, News::Lsa { gone: true, data, .. } if data.len() == HDR)));
    assert_eq!(see(&net, 2), [None, None, some("everyone")]);
    // What a client leaves behind goes too.
    let n = &mut net.nodes[0];
    n.e.now = net.now;
    n.api.close(1, Some(&mut n.e));
    net.run(10_000);
    assert_eq!(see(&net, 1), [None, None, None]);
}

#[test]
fn nonsense() {
    let mut net = row();
    net.nodes[0].api.open(1);
    net.run(50_000);
    let mut rng = igp::timer::Rng::new(5);
    for _ in 0..20_000 {
        let len = rng.u32() as usize % 40;
        let b: Vec<u8> = (0..len).map(|_| if rng.u32() % 2 == 0 { 0 } else { rng.u32() as u8 }).collect();
        ask(&mut net, 1, (rng.u32() % 24) as u8, &b);
        let _ = split(&b);
        let _ = News::parse((rng.u32() % 24) as u8, &b);
    }
}

/// Another process gets the connections, unless a client is just coming.
fn take_over(l: &mut Listener) {
    let (mut out, input) = module_api::handover::pair(1).unwrap();
    if l.export(&mut out).is_err() {
        return;
    }
    out.finish().unwrap();
    let (mut input, mut new) = (input().unwrap(), None);
    while let Some(r) = input.next().unwrap() {
        match &mut new {
            None => new = Some(Listener::adopt(r).unwrap()),
            Some(n) => n.adopt_client(r).unwrap(),
        }
    }
    *l = new.unwrap();
}

/// Real connections, to an engine whose time does not go on.
#[test]
fn connections() {
    let mut net = row();
    net.run(60_000);
    let mut l = Listener::new("127.0.0.1:0".parse().unwrap()).unwrap();
    let SocketAddr::V4(to) = l.address().unwrap() else { panic!() };
    let client = std::thread::spawn(move || {
        let mut c = Client::connect(to, None).unwrap();
        c.register(10, 222).unwrap();
        assert!(matches!(c.register(10, 1), Err(Error::Refused(IN_USE))));
        c.watch(1 << 9).unwrap();
        let none = Ipv4Addr::UNSPECIFIED;
        c.originate(none, none, 10, 222, 1, b"some").unwrap();
        c.sync_lsdb(1).unwrap();
        c.sync_state().unwrap();
        let mut all = vec![];
        while !matches!(all.last(), Some(News::RouterId(_))) {
            all.push(c.news(Duration::from_secs(5)).unwrap().expect("news"));
        }
        assert_eq!(all[0], News::Ready { kind: 10, opaque: 222, at: none });
        assert!(all.iter().any(|n| matches!(n, News::Lsa { own: true, data, .. } if data[20..] == *b"some")), "{all:?}");
        assert_eq!(all.iter().filter(|n| matches!(n, News::Lsa { data, .. } if data[3] == 1)).count(), 3);
    });
    let (tx, rx) = channel();
    loop {
        if net.replacing {
            take_over(&mut l);
        }
        let mut fds = vec![];
        l.fds(&mut fds);
        let mut p: Vec<_> = fds.iter().map(|fd| sys::watch(fd, false)).collect();
        sys::poll(&mut p, Some(std::time::Duration::from_millis(20)));
        let e = &mut net.nodes[0].e;
        if let Ok(c) = rx.try_recv() {
            l.open(c).unwrap();
            l.server.engine(Some(e), true);
        }
        for f in p.iter().filter(|p| p.revents != 0) {
            if l.is_listener(f.fd) {
                let tx = tx.clone();
                l.accept(move |c| tx.send(c).unwrap());
                continue;
            }
            for d in l.read(f.fd).map_or(vec![], |r| r.1) {
                match d {
                    Did::Request(kind, seq, b) => l.server.request(1, kind, seq, &b, Some(e)),
                    Did::Close => {
                        l.server.close(1, Some(e));
                        assert!(e.areas[&0].db.of(10).all(|(_, l)| l.max_aged(net.now)));
                        client.join().unwrap();
                        return;
                    }
                }
            }
            for o in std::mem::take(&mut e.out) {
                if let ospf::engine::Out::Api(x) = o {
                    l.server.event(x);
                }
            }
        }
        assert!(l.send(net.now).is_empty());
    }
}
