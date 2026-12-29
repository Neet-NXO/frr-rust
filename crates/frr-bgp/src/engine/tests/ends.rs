//! Sessions that end while something else goes on, and what does not fit in messages.

use super::*;

const P: &str = "10.1.0.0/16";

const DYNAMIC: &str = " neighbor D peer-group
 neighbor D remote-as external
 bgp listen range 10.0.0.16/28 peer-group D
";

/// One neighbour that is configured, and two that are not.
fn dynamic(more: &str) -> Net {
    let mut n = net(&[11], &format!("{DYNAMIC}{more}"));
    for p in [17, 18] {
        connect(&mut n, p);
    }
    n.run();
    n
}

fn connect(n: &mut Net, p: u8) {
    let (reply, mut rx) = tokio::sync::oneshot::channel();
    n.e.handle(Event::Dynamic { inst: None, addr: ip(p), reply });
    assert_eq!(rx.try_recv(), Ok(true), "{p}");
    n.up_with(p, |o| o.asn = 65000 + p as u32);
    n.run();
}

/// What the neighbour was told at the end. Afterwards it is nobody's any more.
#[track_caller]
fn ended(n: &mut Net, p: u8) -> (u8, u8) {
    n.run();
    assert!(!n.e.by_addr.contains_key(&(0, ip(p))), "{p} is still there");
    let s = n.sims.remove(&p).unwrap();
    s.closed.map(|c| (c.code, c.sub)).expect("no NOTIFICATION")
}

fn there(n: &Net) -> Vec<u8> {
    let mut v: Vec<u8> = n.e.live_peers().filter(|p| p.sess.is_some()).map(|p| match p.conf.addr { IpAddr::V4(a) => a.octets()[3], _ => 0 }).collect();
    v.sort_unstable();
    v
}

#[test]
fn dynamic_neighbours_end_in_every_way() {
    let mut n = dynamic(" address-family ipv4 unicast\n  neighbor D maximum-prefix 3\n  neighbor D soft-reconfiguration inbound\n");
    n.send(17, "10.17.0.0/16", "");
    n.send(18, "10.18.0.0/16", "");
    assert_eq!(n.adv(11, "10.17.0.0/16"), "nh=10.0.0.1 path=65000,65017");

    n.cmd("clear bgp 10.0.0.17");
    assert_eq!(ended(&mut n, 17), (6, 4), "administrative reset");
    assert_eq!((there(&n), n.adv(11, "10.17.0.0/16").to_string()), (vec![11, 18], "-".into()));
    connect(&mut n, 17);
    n.cmd("clear bgp *");
    assert_eq!((ended(&mut n, 17), ended(&mut n, 18)), ((6, 4), (6, 4)));
    n.sims.remove(&11);
    n.up(11);

    // The group gets other settings.
    for p in [17, 18] {
        connect(&mut n, p);
    }
    n.conf("router bgp 65000\n neighbor D timers 5 15");
    assert_eq!((ended(&mut n, 17), ended(&mut n, 18)), ((6, 6), (6, 6)));

    // Too many routes, in one message and in several.
    let items = |n: &Net, from: u8, k: u8| (from..from + k).map(|i| n.item(&format!("10.99.{i}.0/24")).1).collect::<Vec<_>>();
    for at_once in [true, false] {
        for p in [17, 18] {
            connect(&mut n, p);
        }
        let l = items(&n, 0, 4);
        let parts: Vec<&[Nlri]> = if at_once { vec![&l] } else { l.chunks(1).collect() };
        let a = attrs(17, true, "");
        let d: Vec<u8> = parts.into_iter().flat_map(|p| n.encode(17, V4Unicast, p, Some(&a))).collect();
        n.feed(17, &d);
        assert_eq!(ended(&mut n, 17), (6, 1), "maximum-prefix");
        assert_eq!(there(&n), [11, 18]);
        assert_eq!(n.best("10.99.0.0/24"), "-");
        n.cmd("clear bgp 10.0.0.18");
        ended(&mut n, 18);
    }

    // A lower limit counts for what is there already.
    connect(&mut n, 17);
    let d = n.encode(17, V4Unicast, &items(&n, 0, 3), Some(&attrs(17, true, "")));
    n.feed(17, &d);
    n.run();
    assert_eq!(there(&n), [11, 17]);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor D maximum-prefix 2");
    assert_eq!(ended(&mut n, 17), (6, 1));

    // Their addresses are nobody's any more, then the whole instance goes.
    connect(&mut n, 17);
    n.conf("router bgp 65000\n no bgp listen range 10.0.0.16/28 peer-group D");
    assert_eq!(ended(&mut n, 17), (6, 3));
    n.conf("router bgp 65000\n bgp listen range 10.0.0.16/28 peer-group D");
    connect(&mut n, 18);
    n.finish();
}

/// Whatever is in the message that exceeds the limit: nothing of it stays.
#[test]
fn nothing_stays_when_the_limit_is_exceeded() {
    let mut n = net(&[11, 12], " address-family ipv4 unicast\n  neighbor 10.0.0.11 maximum-prefix 5\n");
    let l: Vec<Nlri> = (0..20).map(|i| n.item(&format!("10.99.{i}.0/24")).1).collect();
    let mut d = n.encode(11, V4Unicast, &l, Some(&attrs(11, true, "")));
    // More in the same batch.
    d.extend(n.encode(11, V4Unicast, &[n.item("10.98.0.0/16").1], Some(&attrs(11, true, "med=1"))));
    n.feed(11, &d);
    n.run();
    assert_eq!(n.sims.remove(&11).unwrap().closed.map(|c| (c.code, c.sub)), Some((6, 1)));
    assert_eq!(n.e.insts[0].tabs[0].as_ref().unwrap().t.path_count(), 0);
    assert!(n.sims[&12].adj.is_empty());
    // And it is counted from the beginning when it comes back.
    n.cmd("clear bgp 10.0.0.11");
    n.up(11);
    let d = n.encode(11, V4Unicast, &l[..5], Some(&attrs(11, true, "")));
    n.feed(11, &d);
    n.run();
    assert_eq!((there(&n), n.sims[&12].adj.len()), (vec![11, 12], 5));
    n.finish();
}

/// Each family has its limit, and tells when it is reached.
#[test]
fn limits_of_two_families_warn_separately() {
    let mut n = net(&[11], " address-family ipv4 unicast\n  neighbor 10.0.0.11 maximum-prefix 1 warning-only\n address-family ipv6 unicast\n  neighbor 10.0.0.11 activate\n  neighbor 10.0.0.11 maximum-prefix 1 warning-only\n");
    n.send(11, "10.1.0.0/16", "");
    n.send(11, "10.2.0.0/16", "");
    let id = n.sims[&11].id;
    assert_eq!((n.e.peer(id).warned[0], n.e.peer(id).warned[1]), (true, false));
    n.finish();
}

/// The filter that we send does not fit in one message.
#[test]
fn long_filters_are_sent_in_parts() {
    let list = |k: u32, from: u32| (from..from + k).map(|i| format!("ip prefix-list L seq {} permit 10.{}.{}.0/24\n", i + 1, i >> 8, i & 255)).collect::<String>();
    let conf = " neighbor 10.0.0.12 remote-as 65012\n address-family ipv4 unicast\n neighbor 10.0.0.12 capability orf prefix-list send\n neighbor 10.0.0.12 prefix-list L in\n";
    let mut n = net(&[], &format!("{conf}{}", list(1000, 0)));
    n.replace = false;
    // Messages as they are.
    let sent = |n: &mut Net| {
        let s = n.sims.get_mut(&12).unwrap();
        let mut v = vec![];
        while let Ok(o) = s.rx.try_recv() {
            let Out::Own(d) = o else { continue };
            if d[18] == wire::MSG_ROUTE_REFRESH {
                assert!(d.len() <= wire::MAX_MSG && d.len() == u16::from_be_bytes([d[16], d[17]]) as usize);
                assert_eq!(u16::from_be_bytes([d[25], d[26]]) as usize, d.len() - 27);
                v.push((d[23], d[27..].to_vec()));
            }
        }
        v
    };
    n.up_with(12, |o| o.orf = vec![(V4Unicast, true, false)]);
    let first = sent(&mut n);
    assert_eq!(first.iter().map(|x| x.0).collect::<Vec<_>>(), [2, 2, 1], "only the last one starts");
    let all: Vec<u8> = first.into_iter().flat_map(|x| x.1).collect();
    assert_eq!(all.chunks(11).map(|c| u32::from_be_bytes([c[1], c[2], c[3], c[4]])).collect::<Vec<_>>(), (1..=1000).collect::<Vec<_>>());
    n.e.configure(&list(1, 1000)).unwrap();
    let next = sent(&mut n);
    assert_eq!((next.len(), next[0].1[0], next[2].0), (3, 0x80, 1), "first the old one goes");
    assert!(next[1..].iter().all(|x| x.1[0] != 0x80));
    n.finish();
}

/// A filter that comes in parts counts when it is complete, or when the neighbour asks for its
/// routes.
#[test]
fn filters_in_parts() {
    let mut n = net(&[11], " neighbor 10.0.0.12 remote-as 65012\n address-family ipv4 unicast\n neighbor 10.0.0.12 capability orf prefix-list receive\n");
    n.up_with(12, |o| o.orf = vec![(V4Unicast, false, true)]);
    n.send(11, "10.1.0.0/16", "");
    n.send(11, "10.2.0.0/16", "");
    let (id, ep) = (n.sims[&12].id, n.sims[&12].epoch);
    let add = |seq: u32, p: &str| OrfOp::Add { seq, rule: crate::policy::PrefixRule { permit: true, prefix: p.parse().unwrap(), ge: 16, le: 16, any: false, wild: None } };
    let send = |n: &mut Net, entries, defer| {
        n.e.handle(Event::Orf { peer: id, epoch: ep, family: V4Unicast, entries, defer });
        n.run();
    };
    send(&mut n, vec![add(1, "10.1.0.0/16")], true);
    assert!(n.sims[&12].adj.is_empty(), "the rest is missing");
    send(&mut n, vec![add(2, "10.2.0.0/16")], false);
    assert_eq!(n.sims[&12].adj.len(), 2);
    send(&mut n, vec![OrfOp::Clear, add(1, "10.1.0.0/16")], true);
    let b = Batch { runs: vec![Run::Refresh(V4Unicast, 0)], ..Default::default() };
    n.e.handle(Event::Updates { peer: id, epoch: ep, batch: b, permit: None });
    n.run();
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), ["10.1.0.0/16"]);
    n.finish();
}

/// Routes whose attributes do not fit in a message for a neighbour without long messages.
#[test]
fn attributes_that_are_too_long() {
    let mut n = net(&[], " neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.13 remote-as 65013\n address-family ipv4 vpn\n  neighbor 10.0.0.11 activate\n  neighbor 10.0.0.12 activate\n  neighbor 10.0.0.13 activate\n");
    for (p, long) in [(11, true), (12, false), (13, true)] {
        n.up_with(p, |o| o.ext_msg = long);
    }
    n.run();
    let rd: wire::nlri::RouteDist = "65011:1".parse().unwrap();
    let vpn = |s: &str| Nlri { key: wire::nlri::vpn_key(rd, &s.parse().unwrap()), path_id: 0, label: 0x641 };
    let feed = |n: &mut Net, f: Family, i: Nlri, comms: u32| {
        let mut a = attrs(11, true, "");
        a.set_communities((0..comms).map(|i| 65011 << 16 | i).collect());
        if f == V4Vpn {
            a.ecomm = crate::blob::Blob::new(&attr::parse_ecomm(2, "65011:1").unwrap());
        }
        let mut p = Packed::default();
        let left = build_announce(&a, f, EncodeCtx { as4: true, ibgp: false }, wire::MAX_EXT_MSG, false, &[i], |x: &Nlri, o: &mut Vec<u8>| nlri::encode(f, x.key.as_ref(), None, x.label, None, o), &mut p);
        assert!(left.is_empty());
        n.feed(11, &p.data);
        n.run();
    };
    let u = n.item(P).1;
    for f in [V4Unicast, V4Vpn] {
        let item = || if f == V4Vpn { vpn(P) } else { u.clone() };
        let has = |n: &Net, p: u8| n.sims[&p].adj.len();
        feed(&mut n, f, item(), 3);
        assert_eq!((has(&n, 12), has(&n, 13)), (1, 1));
        // 6000 octets of communities. `Sim` checks the length of each message.
        feed(&mut n, f, item(), 1500);
        assert_eq!((has(&n, 12), has(&n, 13)), (0, 1), "{}: the old route must not stay", f.name());
        // Around the limit, one octet at a time would be no different from one community.
        for c in 960..1020 {
            feed(&mut n, f, item(), c);
        }
        assert_eq!((has(&n, 12), has(&n, 13)), (0, 1));
        feed(&mut n, f, item(), 4);
        assert_eq!((has(&n, 12), has(&n, 13)), (1, 1));
        let d = n.encode(11, f, &[item()], None);
        n.feed(11, &d);
        n.run();
        assert_eq!((has(&n, 12), has(&n, 13)), (0, 0));
    }
    n.finish();
}

#[test]
fn confederation_segments_from_outside() {
    let mut n = net(&[11, 12], "");
    let mut a = attrs(11, true, "");
    n.send(11, P, "");
    assert_eq!(n.best(P), "11");
    a.as_path = crate::blob::Blob::new(&aspath::prepend(&a.as_path, 64600, 1, aspath::CONFED_SEQ));
    let d = n.encode(11, V4Unicast, &[n.item(P).1], Some(&a));
    n.feed(11, &d);
    n.run();
    assert_eq!((n.best(P), n.adv(12, P).to_string()), ("-".into(), "-".into()), "treated as withdrawn");
    n.finish();
}

/// Neighbours can use new path ids for ever.
#[test]
fn transmit_ids_are_used_again() {
    let mut n = net(&[], " neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n address-family ipv4 unicast\n  neighbor 10.0.0.12 addpath-tx-all-paths\n");
    n.replace = false;
    n.up_with(11, |o| o.addpath = vec![(V4Unicast, false, true)]);
    n.up_with(12, |o| o.addpath = vec![(V4Unicast, true, false)]);
    n.run();
    let a = attrs(11, true, "");
    let item = |n: &Net, i: u32| Nlri { path_id: 0x10_0000 + i, ..n.item(P).1 };
    let mut names: HashSet<String> = HashSet::new();
    for round in 0..5 {
        for i in 0..700 {
            let i = round * 700 + i;
            let mut d = n.encode(11, V4Unicast, &[item(&n, i)], Some(&a));
            if i > 0 {
                d.extend(n.encode(11, V4Unicast, &[item(&n, i - 1)], None));
            }
            n.feed(11, &d);
        }
        n.work();
        n.e.tick();
        assert_eq!(n.sims[&12].adj.len(), 1);
        names.extend(n.sims[&12].adj.keys().cloned());
        // This one is known to the neighbour under a name that nobody else gets.
        let all = n.e.tx_ids.all();
        assert!(all.len() <= 1400, "{}", all.len());
        assert_eq!(all.iter().map(|x| x.2).collect::<HashSet<_>>().len(), all.len());
    }
    let last = item(&n, 5 * 700 - 1);
    let d = n.encode(11, V4Unicast, &[last], None);
    n.feed(11, &d);
    n.work();
    assert!(n.sims[&12].adj.is_empty());
    n.finish();
}

/// Who has to know a password when it connects.
#[test]
fn passwords_of_listen_ranges() {
    let mut n = net(&[], " neighbor D peer-group
 neighbor D remote-as external
 neighbor D password one
 neighbor E peer-group
 neighbor E remote-as external
 neighbor F peer-group
 neighbor F remote-as external
 neighbor F password two
 bgp listen range 10.0.0.0/24 peer-group D
 bgp listen range 10.0.0.128/25 peer-group E
 bgp listen range 10.0.0.192/26 peer-group F
 bgp listen range 2001:db8::/64 peer-group F
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 password three
 neighbor 10.0.0.200 remote-as 65003
 neighbor 192.0.2.1 remote-as 65004
");
    let keys = n.e.range_keys(&None);
    // As the kernel looks: the longest prefix counts.
    let key = |a: &str| {
        let a: IpAddr = a.parse().unwrap();
        keys.iter().filter(|k| k.0.contains_addr(a)).max_by_key(|k| k.0.len).map(|k| k.1.as_str())
    };
    for (a, want) in [
        ("10.0.0.0", Some("one")), ("10.0.0.1", None), ("10.0.0.2", Some("one")), ("10.0.0.127", Some("one")),
        ("10.0.0.128", None), ("10.0.0.191", None), ("10.0.0.192", Some("two")), ("10.0.0.199", Some("two")),
        ("10.0.0.200", None), ("10.0.0.201", Some("two")), ("10.0.0.255", Some("two")), ("10.0.1.0", None),
        ("192.0.2.1", None), ("2001:db8::1", Some("two")), ("2001:db8:0:1::", None),
    ] {
        assert_eq!(key(a), want, "{a}");
    }
    assert!(keys.len() <= 7 + 6 + 1, "{keys:?}");
    n.conf("router bgp 65000\n no neighbor D password\n no neighbor F password");
    assert_eq!(n.e.range_keys(&None), []);
    n.finish();
}
