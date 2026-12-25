//! The work of a router goes over to another process, and nobody notices. All other tests
//! are here once more, with routers that are replaced all the time: see `common`.

#[path = "basic.rs"]
mod basic;
mod common;
#[path = "fabric.rs"]
mod fabric;
#[path = "lfa.rs"]
mod lfa;
#[path = "lfa_frr.rs"]
mod lfa_frr;
#[path = "snmp.rs"]
mod snmp;

use common::*;
use isis::engine::Out;
use isis::tlv::*;
use rib_api::Proto;
use std::collections::BTreeMap;

/// Three routers on a LAN, r4 behind r3, and routes from elsewhere on r4.
fn lan() -> Net {
    let mut net = Net::new();
    for i in 1..=4 {
        let one = |n: &str, more: &str| format!("interface {n}\n ip router isis 1\n ipv6 router isis 1\n{more}exit\n");
        let p2p = " isis network point-to-point\n";
        let ifs = one("lo", "") + &one("eth0", if i == 4 { p2p } else { "" }) + &one("eth1", p2p);
        net.router(&format!("{ifs}router isis 1\n net 49.0001.0000.0000.000{i}.00\n lsp-gen-interval 1\n redistribute ipv4 static level-2\n"));
        net.iface(i - 1, "lo", &[&format!("10.0.0.{i}/32")]);
    }
    net.link(&[(0, "eth0", &["10.1.0.1/24"]), (1, "eth0", &["10.1.0.2/24"]), (2, "eth0", &["10.1.0.3/24"])]);
    net.link(&[(2, "eth1", &["10.2.0.3/24"]), (3, "eth0", &["10.2.0.4/24"])]);
    net.run(30_000);
    (0..5).for_each(|n| net.redist(3, Proto::Static, &format!("10.9.{n}.0/24"), true));
    net.run(30_000);
    net
}

/// Whatever a change would show in: adjacencies, LSPs and routes of all.
fn state(net: &Net) -> Vec<String> {
    let one = |n: &Node| {
        let adjs: Vec<_> = n.e.circuits.values().flat_map(|c| c.adjs.iter().map(|(k, a)| (*k, a.state, a.flaps, a.since, a.num, a.dis_changes))).collect();
        let lsps: BTreeMap<_, _> = [1, 2].into_iter().flat_map(|l| n.e.lv(l).db.iter().map(move |(k, x)| ((l, *k), (x.view().seq(), x.dead())))).collect();
        format!("{adjs:?}\n{lsps:?}\n{:?}", n.fib)
    };
    net.nodes.iter().map(one).collect()
}

/// It takes a while until the new one works, or until the old one knows that it does not.
#[test]
fn it_takes_time() {
    let mut net = lan();
    let before = state(&net);
    assert!(before[0].contains("10.9.4.0") && !before.concat().contains("true)"));
    let mut hellos = 0;
    // Shorter than the refresh of the LSPs.
    for n in 0..60 {
        let i = n % 4;
        let sent = net.nodes[i].e.stats.tx;
        net.hand_over_slowly(i, [0, 5, 300, 9000][n / 4 % 4], n % 3 != 1);
        net.run(9500);
        hellos += net.nodes[i].e.stats.tx.iter().zip(sent).map(|(a, b)| a - b).take(3).sum::<u64>();
        for (a, b) in state(&net).iter().zip(&before) {
            assert_eq!(a, b, "{n}");
        }
    }
    assert!(hellos > 60 * 3, "{hellos}");
    // Changes meanwhile come through, only later.
    net.hand_over_slowly(2, 2000, true);
    net.redist(3, Proto::Static, "10.9.4.0/24", false);
    net.run(1000);
    assert_ne!(net.route(0, "10.9.4.0/24"), "-");
    net.run(5000);
    assert_eq!(net.route(0, "10.9.4.0/24"), "-");
    net.hand_over_slowly(3, 2000, false);
    net.redist(3, Proto::Static, "10.9.4.0/24", true);
    net.run(7000);
    assert_eq!(net.route(0, "10.9.4.0/24"), "10.1.0.3 [20]");
}

/// Interfaces and other things have changed when the new one takes over.
#[test]
fn something_else_has_changed() {
    let mut net = lan();
    let now = net.now;
    let old = |net: &mut Net, i: usize| {
        net.nodes[i].e.tick(now);
        (export(&net.nodes[i].e), net.nodes[i].e.circuits.keys().copied().collect::<Vec<_>>())
    };
    let (bytes, all) = old(&mut net, 2);
    assert_eq!(all, [1, 2, 3]);
    // One has gone, one is down, and there are other routes from elsewhere.
    let e = &mut net.nodes[2].e;
    let was = e.links.clone();
    e.links.remove(&3);
    e.links.get_mut(&2).unwrap().oper_up = false;
    let mut new = adopt(e, &bytes, now).unwrap();
    let before = new.installed.len();
    assert_eq!((new.circuits.len(), before > 5), (3, true));
    new.go(now);
    new.tick(now);
    assert_eq!(new.circuits.keys().copied().collect::<Vec<_>>(), [1, 2]);
    assert!(new.circuits.values().all(|c| c.adjs.is_empty()) && !new.circuits[&2].up);
    new.tick(now + 1000);
    let gone = |o: &isis::engine::Out| if let isis::engine::Out::Routes(b) = o { b.ops().iter().filter(|o| o.attrs.is_none()).count() } else { 0 };
    assert_eq!((new.out.iter().map(gone).sum::<usize>(), new.installed.len()), (before, 0));
    net.nodes[2].e.links = was;
    let (bytes, _) = old(&mut net, 3);
    let e = &mut net.nodes[3].e;
    e.redist.clear();
    e.hostname = "other".into();
    let mut new = adopt(e, &bytes, now).unwrap();
    new.go(now);
    let seq = |e: &isis::engine::Engine| e.lv(2).db.values().filter(|l| l.own).map(|l| l.view().seq()).max().unwrap();
    let before = seq(&new);
    new.tick(now + 1000);
    assert_eq!(seq(&new), before + 1);
    assert_eq!(new.lv(2).ext.len(), 0);
}

/// Behind r3 is a square of other routers, with 8 networks each.
#[test]
fn large_network() {
    const N: u32 = if cfg!(debug_assertions) { 20 } else { 50 };
    let mut net = lan();
    let (mut now, mac) = (net.now, net.nodes[2].links[&2].mac[..].try_into().unwrap());
    let e = &mut net.nodes[0].e;
    let r3 = [0, 0, 0, 0, 0, 3, 0, 0];
    let id = |i: u32| [0, 1, 0, 0, (i >> 8) as u8, i as u8, 0, 0];
    let is = |to: &[LspId]| [vec![T_IS, 11 * to.len() as u8], to.iter().flat_map(|t| [&t[..7], &[0, 0, 10, 0]].concat()).collect()].concat();
    let square = (0..N * N).map(|i| {
        let (x, y) = (i % N, i / N);
        let to = [(x > 0).then(|| id(i - 1)), (x < N - 1).then(|| id(i + 1)), (y > 0).then(|| id(i - N)), (y < N - 1).then(|| id(i + N)), (i == 0).then_some(r3)];
        let nets = (i * 8..i * 8 + 8).flat_map(|i| [T_IP, 8, 0, 0, 0, 1, 24, 20, (i >> 8) as u8, i as u8]);
        let to = is(&to.into_iter().flatten().collect::<Vec<_>>());
        (id(i), 1, [T_PROTO, 1, NLPID4].into_iter().chain(to).chain(nets).collect())
    });
    let x = e.lv(2).db[&r3].view();
    let all: Vec<(LspId, u32, Vec<u8>)> = [(r3, x.seq() + 1, [&x.0[LSP_HDR..], &is(&[id(0)])].concat())].into_iter().chain(square).collect();
    e.now = now;
    all.iter().for_each(|(id, seq, tlvs)| e.rx(2, mac, &build_lsp(2, id, *seq, 1200, 3, tlvs, &Password::None)));
    for _ in 0..100 {
        now += 100;
        e.tick(now);
    }
    e.out.clear();
    assert!(e.installed.len() > 8 * N as usize * N as usize);
    let time = std::time::Instant::now();
    let bytes = export(e);
    let exported = time.elapsed();
    let mut new = adopt(e, &bytes, now).unwrap();
    let adopted = time.elapsed() - exported;
    assert_same(&bytes, &export(&new));
    let time = std::time::Instant::now();
    new.go(now);
    new.tick(now);
    println!("{} routers: {} bytes, export {exported:?}, adopt {adopted:?}, go {:?}", N * N, bytes.len(), time.elapsed());
    // Its acknowledgements are due as before, and there is nothing else.
    new.tick(now + 1000);
    e.tick(now + 1000);
    assert_eq!(new.out.iter().filter(|o| !matches!(o, Out::Send { .. })).collect::<Vec<_>>(), Vec::<&Out>::new());
}

fn swap(bytes: &[u8], a: &str, b: &str) -> Vec<u8> {
    assert_eq!(a.len(), b.len());
    let mut v = bytes.to_vec();
    let at: Vec<usize> = v.windows(a.len()).enumerate().filter(|(_, w)| *w == a.as_bytes()).map(|x| x.0).collect();
    assert!(!at.is_empty(), "{a}");
    at.into_iter().for_each(|i| v[i..i + a.len()].copy_from_slice(b.as_bytes()));
    v
}

/// What is refused, and what is skipped, as another version may write it.
#[test]
fn other_versions() {
    let mut net = lan();
    let now = net.now;
    let e = &mut net.nodes[2].e;
    e.tick(now);
    let bytes = export(e);
    let why = |b: &[u8]| adopt(&net.nodes[2].e, b, now).err().map(|e| e.to_string()).unwrap_or_default();
    assert_eq!(why(&bytes), "");
    // A timer that is not known, and a record that one can do without.
    assert_eq!(why(&swap(&bytes, "Csnp", "Csn2")), "");
    assert!(why(&swap(&bytes, "lsps", "lspz")).contains("unknown record 'lspz'"));
    assert!(why(&swap(&bytes, "spf_runs", "spf_RUNS")).contains("spf_runs"));
    for cut in 1..40 {
        assert!(!why(&bytes[..bytes.len() * cut / 40]).is_empty());
    }
    // Another router, and an interface that is not configured.
    let conf = net.nodes[2].e.conf.clone();
    net.nodes[2].e.conf.sys[5] = 9;
    assert!(adopt(&net.nodes[2].e, &bytes, now).err().unwrap().to_string().contains("another one"));
    net.nodes[2].e.conf = conf;
    net.nodes[2].e.conf.ifs.remove("eth1");
    assert!(adopt(&net.nodes[2].e, &bytes, now).err().unwrap().to_string().contains("no configuration for eth1"));
}

/// `area.hex` has what a router of the last release has handed over, with as much in it as
/// possible. With `GOLDEN=1` in the environment it is written anew, which is right only if
/// the old one can still be read.
#[test]
fn last_release() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/area.hex");
    let mut net = Net::new();
    for i in 1..=3 {
        let one = |n: &str, more: &str| format!("interface {n}\n ip router isis 1\n ipv6 router isis 1\n{more}exit\n");
        let ifs = one("lo", "") + &one("eth0", " isis fast-reroute ti-lfa\n") + &one("eth1", " isis network point-to-point\n isis bfd\n isis mpls ldp-sync\n");
        net.router(&format!("{ifs}affinity-map RED bit-position 3\nrouter isis 1\n net 49.0001.0000.0000.000{i}.00\n topology ipv6-unicast\n metric-style wide\n mpls-te on\n set-overload-bit on-startup 600\n \
            redistribute ipv4 static level-2\n segment-routing on\n segment-routing prefix 10.0.0.{i}/32 index {i}\n segment-routing prefix 10.0.0.{i}/32 algorithm 128 index 1{i}\n \
            flex-algo 128\n  advertise-definition\n exit\n segment-routing srv6\n  locator L\n exit\nexit\n"));
        net.iface(i - 1, "lo", &[&format!("10.0.0.{i}/32"), &format!("2001:db8::{i}/128")]);
        let prefix = format!("fc00:0:{i}::/48").parse().unwrap();
        net.nodes[i - 1].e.set_locator("L", Some(rib_api::Locator { name: "L".into(), prefix, block_len: 32, node_len: 16, func_len: 16, usid: false, psp: false }));
    }
    net.link(&[(0, "eth0", &["10.1.0.1/24"]), (1, "eth0", &["10.1.0.2/24"]), (2, "eth0", &["10.1.0.3/24"])]);
    net.link(&[(1, "eth1", &["10.2.0.2/24"]), (2, "eth1", &["10.2.0.3/24"])]);
    net.redist(1, Proto::Static, "10.9.0.0/16", true);
    net.redist(2, Proto::Static, "10.8.0.0/16", true);
    net.run(60_000);
    net.nodes[1].e.ldp_synced(3, true);
    net.nodes[2].e.ldp_synced(3, true);
    net.run(40_000);
    let now = net.now;
    let e = &mut net.nodes[1].e;
    e.tick(now);
    if std::env::var_os("GOLDEN").is_some() {
        std::fs::write(file, export(e).iter().map(|b| format!("{b:02x}")).collect::<String>() + "\n").unwrap();
    }
    let hex = std::fs::read_to_string(file).unwrap();
    let bytes: Vec<u8> = hex.trim().as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect();
    let mut new = adopt(e, &bytes, now).unwrap();
    new.go(now);
    new.tick(now);
    let up = |e: &isis::engine::Engine| e.circuits.values().map(|c| c.adjs.values().filter(|a| a.up() && a.sids.iter().flatten().count() > 0).count()).collect::<Vec<_>>();
    assert_eq!((up(&new), new.starting), (vec![0, 4, 1], true));
    for l in [1, 2] {
        assert_eq!((new.lv(l).db.len(), new.lv(l).trees.len()), (e.lv(l).db.len(), e.lv(l).trees.len()));
    }
    assert_eq!((new.installed.len(), new.sr.labels.len(), new.srv6.sids.len()), (e.installed.len(), e.sr.labels.len(), e.srv6.sids.len()));
    // Nothing is new in the RIB, nor for the neighbours but hellos and the like.
    new.tick(now + 1000);
    let news = |o: &Out| match o {
        Out::Send { pdu, .. } => matches!(pdu[4], LSP_L1 | LSP_L2),
        Out::Ted(..) => false,
        _ => true,
    };
    let news: Vec<_> = new.out.iter().filter(|o| news(o)).collect();
    assert!(news.is_empty(), "{news:?}");
}
