//! Another process takes the place of a router's. Its neighbors, hosts and the packets that it
//! forwards do not notice.

use super::*;
use frr_pim::wire::pim;
use module_api::Module;
use proto_rt::sock::strip_ipv4;
use proto_rt::Sock;
use serde_json::Value;
use std::time::Instant;

fn module(v6: bool) -> &'static dyn Module {
    if v6 { &frr_pim::PIM6 } else { &frr_pim::PIM }
}
fn start(ns: &Ns, conf: &str) -> Host {
    Host::start(ns, &[&frr_pim::PIM, &frr_pim::PIM6], conf)
}

/// Numbered packets from one host to another, of which none may be missing.
struct Stream {
    snd: Task,
    _rcv: Task,
    got: Arc<Mutex<Vec<(u64, Instant)>>>,
    checked: u64,
}
impl Stream {
    fn new(l: &Line, src: &str, group: &str, source: Option<&str>) -> Stream {
        Stream::between(&l.s, &l.h, src, group, source)
    }
    fn between(from: &Ns, to: &Ns, src: &str, group: &str, source: Option<&str>) -> Stream {
        let got = Arc::new(Mutex::new(vec![]));
        let g = got.clone();
        let rcv = listener(to, "eth0", group, source, move |n| g.lock().unwrap().push((n, Instant::now())));
        // Only few would wait for the tree.
        std::thread::sleep(Duration::from_secs(3));
        Stream { snd: stream(from, "eth0", src, group, Duration::from_micros(500)), _rcv: rcv, got, checked: 0 }
    }
    /// What is sent from now on counts.
    fn begin(&mut self) {
        self.got.lock().unwrap().clear();
        // One can be under way and not be counted yet.
        self.checked = self.snd.count() + 1;
    }
    /// All has arrived since the last time, and nothing twice.
    #[track_caller]
    fn check(&mut self, what: &str) {
        let (from, to) = (self.checked, self.snd.count());
        let end = Instant::now() + Duration::from_secs(5);
        while self.got.lock().unwrap().iter().all(|x| x.0 < to) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut got = self.got.lock().unwrap();
        let gap = got.windows(2).map(|w| w[1].1 - w[0].1).max().unwrap_or_default();
        let mut n = vec![0; (to - from) as usize];
        got.retain(|x| match x.0.checked_sub(from).and_then(|i| n.get_mut(i as usize)) {
            Some(n) => { *n += 1; false }
            None => x.0 >= to,
        });
        self.checked = to;
        let lost: Vec<u64> = (from..to).filter(|i| n[(i - from) as usize] == 0).collect();
        let twice = n.iter().filter(|n| **n > 1).count();
        eprintln!("{what}: {} packets, {} lost, {twice} twice, longest gap {gap:?}", to - from, lost.len());
        assert!(to > from && lost.is_empty() && twice == 0, "{what}: lost {:?}", &lost[..lost.len().min(20)]);
    }
}

/// Listens to what routers say to their neighbors.
struct Ears {
    v6: bool,
    at: Vec<Sock>,
    /// Generation IDs.
    ids: BTreeMap<(usize, IpAddr), u32>,
}
impl Ears {
    fn new(v6: bool, ns: &[Ns]) -> Ears {
        let at = ns.iter().map(|n| n.run(move || Sock::raw(v6, pim::PROTO).unwrap())).collect();
        Ears { v6, at, ids: BTreeMap::new() }
    }
    /// Nobody has said goodbye, or that it begins anew.
    #[track_caller]
    fn check(&mut self) {
        let mut b = [0; 2000];
        for (i, s) in self.at.iter().enumerate() {
            while let Some(m) = s.recv(&mut b).unwrap() {
                let p = if self.v6 { &b[..m.len] } else { strip_ipv4(&b[..m.len]).unwrap().1 };
                if p[0] & 15 == pim::HELLO {
                    let h = pim::Hello::decode(&p[4..]).unwrap();
                    assert_ne!(h.holdtime, Some(0), "{} says goodbye", m.src);
                    let id = h.gen_id.unwrap();
                    assert_eq!(*self.ids.entry((i, m.src.ip())).or_insert(id), id, "{} begins anew", m.src);
                }
            }
        }
        assert!(self.ids.len() >= self.at.len());
    }
}

/// How long there has been what is shown, in seconds.
fn ages(routers: &[Host], v6: bool, vrf: &dyn Fn(usize) -> &'static str) -> BTreeMap<String, u64> {
    fn find(at: String, v: &Value, out: &mut BTreeMap<String, u64>) {
        let Value::Object(o) = v else { return };
        for (k, v) in o {
            if let Some(t) = v.as_str().filter(|_| k.eq_ignore_ascii_case("uptime")) {
                // "--:--:--" is none.
                if let (3, Ok(t)) = (t.split(':').count(), t.split(':').try_fold(0, |s, x| x.parse::<u64>().map(|x| s * 60 + x))) {
                    out.insert(at.clone(), t);
                }
            } else {
                find(format!("{at} {k}"), v, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    let cmds: &[&str] = if v6 {
        &["pim neighbor", "pim join", "pim upstream", "pim bsr", "mroute", "mld groups", "mld interface"]
    } else {
        &["pim neighbor", "pim join", "pim upstream", "pim bsr", "mroute", "igmp groups", "igmp interface", "msdp peer", "msdp sa"]
    };
    for (i, r) in routers.iter().enumerate() {
        for c in cmds {
            let s = r.show(&format!("show {} {c}{} json", if v6 { "ipv6" } else { "ip" }, vrf(i)));
            find(format!("router {}: {c}", i + 1), &serde_json::from_str(&s).unwrap(), &mut out);
        }
    }
    out
}
/// Everything is still there, and as old as it should be.
#[track_caller]
fn older(before: &(Instant, BTreeMap<String, u64>), now: &BTreeMap<String, u64>) {
    let secs = before.0.elapsed().as_secs();
    let young: Vec<_> = before.1.iter().filter(|(k, t)| **t > 0 && now.get(*k).is_none_or(|n| n + 2 < *t + secs)).map(|(k, t)| (k, t, now.get(k))).collect();
    assert!(young.is_empty(), "after {secs} s: {young:?}");
}

fn no_vrf(_: usize) -> &'static str {
    ""
}

/// Packets that entries of the kernel have counted.
fn counted(r: &Host, v6: bool, vrf: &str) -> u64 {
    fn sum(v: &Value) -> u64 {
        v.as_object().map_or(0, |o| o.iter().map(|(k, v)| if k == "packets" { v.as_u64().unwrap() } else { sum(v) }).sum())
    }
    sum(&serde_json::from_str(&r.show(&format!("show {} mroute{vrf} count json", if v6 { "ipv6" } else { "ip" }))).unwrap())
}

/// One router after the other, twice each: the first new process fails.
fn all_in_turn(what: &str, v6: bool, l: &Line, r: &[Host], vrf: &dyn Fn(usize) -> &'static str, streams: &mut [Stream]) {
    let mut ears = Ears::new(v6, &l.ns);
    let before = (Instant::now(), ages(r, v6, vrf));
    assert!(before.1.len() > 10, "{:?}", before.1);
    streams.iter_mut().for_each(Stream::begin);
    for (i, x) in r.iter().enumerate() {
        for fails in [true, false] {
            let n = counted(x, v6, vrf(i));
            let e = x.try_replace(module(v6), || {
                // Longer than neighbors remember without a Hello.
                std::thread::sleep(Duration::from_secs(if fails { 5 } else { 0 }));
                if fails { Err("it fails".into()) } else { Ok(()) }
            });
            assert_eq!(e.is_err(), fails, "{e:?}");
            std::thread::sleep(Duration::from_secs(5));
            ears.check();
            streams.iter_mut().for_each(|s| s.check(&format!("{what}, router {}, {}", i + 1, if fails { "failed" } else { "replaced" })));
            older(&before, &ages(r, v6, vrf));
            assert!(counted(x, v6, vrf(i)) > n);
        }
    }
}

/// Sparse mode with an RP in the middle, for all sources and for one.
fn sparse(v6: bool) {
    if !ready() {
        return;
    }
    let l = line();
    let r: Vec<Host> = l.ns.iter().map(|n| start(n, &sm_conf(v6))).collect();
    let (src, g, sg) = if v6 { ("2001:db8:1::2", "ff0e::1234", "ff3e::8000:1") } else { ("10.0.1.2", "239.1.1.1", "232.1.1.1") };
    let mut s = [Stream::new(&l, src, g, None), Stream::new(&l, src, sg, Some(src))];
    // Until all is on its shortest way.
    std::thread::sleep(Duration::from_secs(10));
    all_in_turn("sparse mode", v6, &l, &r, &no_vrf, &mut s);

    // The new processes can do more than nothing. What happens while neither works is not lost.
    let (g2, g3) = if v6 { ("ff0e::1235", "ff0e::1236") } else { ("239.1.1.2", "239.1.1.3") };
    let snd2 = sender(&l.s, "eth0", src, g2);
    std::thread::sleep(Duration::from_secs(3));
    let mut tasks = vec![];
    r[2].try_replace(module(v6), || {
        tasks.push(receiver(&l.h, "eth0", g2, None));
        std::thread::sleep(Duration::from_secs(1));
        Ok(())
    }).unwrap();
    eventually("a member that came meanwhile gets packets", 10, || tasks[0].count() > 10);
    let rcv = receiver(&l.h, "eth0", g3, None);
    std::thread::sleep(Duration::from_secs(3));
    r[0].try_replace(module(v6), || {
        tasks.push(sender(&l.s, "eth0", src, g3));
        std::thread::sleep(Duration::from_millis(500));
        Ok(())
    }).unwrap();
    eventually("a source that began meanwhile is heard", 10, || rcv.count() > 10);
    s.iter_mut().for_each(|s| s.check("others come and go"));
    let has = |i: usize, g: &str| r[i].show(&format!("show {} mroute", if v6 { "ipv6" } else { "ip" })).lines().any(|l| l.split_whitespace().any(|w| w == g) && l.contains("e1"));
    assert!((0..3).all(|i| has(i, g3)));
    drop(rcv);
    eventually("nobody wants it any more", 20, || !has(1, g3) && !has(2, g3));
    drop((snd2, tasks));
}
#[test]
fn new_process_sparse_mode() {
    sparse(false);
}
#[test]
fn new_process_sparse_mode_ipv6() {
    sparse(true);
}

#[test]
fn new_process_vrf() {
    for v6 in [false, true] {
        if !vrf_ready(v6) {
            continue;
        }
        let l = line_with_vrf();
        let r: Vec<Host> = (0..3).map(|i| start(&l.ns[i], &vrf_conf(v6, i))).collect();
        let (src, g) = if v6 { ("2001:db8:1::2", "ff0e::1234") } else { ("10.0.1.2", "239.1.1.1") };
        let mut s = [Stream::new(&l, src, g, None)];
        std::thread::sleep(Duration::from_secs(10));
        all_in_turn("VRF", v6, &l, &r, &|i| if i == 1 { " vrf red" } else { "" }, &mut s);
    }
}

#[test]
fn new_process_dense_mode() {
    if !ready() {
        return;
    }
    let l = line();
    let r: Vec<Host> = l.ns.iter().map(|n| start(n, &if_conf(false, "dm"))).collect();
    let mut s = [Stream::new(&l, "10.0.1.2", "239.1.1.1", None)];
    std::thread::sleep(Duration::from_secs(10));
    all_in_turn("dense mode", false, &l, &r, &no_vrf, &mut s);
}

/// Two domains, routers 1 and 2, and router 3 alone. The connection between them has a
/// password.
#[test]
fn new_process_msdp() {
    if !ready() {
        return;
    }
    let l = line();
    let conf = |i: usize| {
        let peer = |to, from| format!(" msdp peer 10.255.0.{to} source 10.255.0.{from}\n msdp peer 10.255.0.{to} password secret\n");
        let peer: &str = &[peer(3, 1), String::new(), peer(1, 3)][i];
        format!("{}router pim\n rp 10.255.0.{}\n join-prune-interval 5\n msdp timers 5 15 3\n{peer}exit\n", if_conf(false, ""), if i == 2 { 3 } else { 1 })
    };
    let r: Vec<Host> = (0..3).map(|i| start(&l.ns[i], &conf(i))).collect();
    let mut s = [Stream::new(&l, "10.0.1.2", "239.1.1.1", None)];
    let knows = |s: &str| r[2].show("show ip msdp sa").lines().any(|l| l.contains(s) && l.contains("10.255.0.1"));
    eventually("the source is known", 60, || knows("239.1.1.1"));
    std::thread::sleep(Duration::from_secs(10));
    // Both ends, with their ports.
    let tcp = || [0, 2].map(|i| {
        let s = l.ns[i].sh("ss -tnH state established");
        s.lines().map(|l| l.split_whitespace().skip(2).collect::<Vec<_>>().join(" ")).filter(|l| l.contains(":639")).collect::<Vec<_>>()
    });
    let before = tcp();
    assert!(before.iter().all(|c| c.len() == 1), "{before:?}");
    all_in_turn("MSDP", false, &l, &r, &no_vrf, &mut s);
    assert_eq!(tcp(), before);
    let _snd = sender(&l.s, "eth0", "10.0.1.2", "239.1.1.2");
    eventually("they go on talking", 30, || knows("239.1.1.2"));
    // The new processes know the passwords, and the socket that listens, too.
    for i in [0, 2] {
        let was = tcp();
        r[i].show(&format!("clear ip msdp peer 10.255.0.{}", 3 - i));
        eventually("another connection", 90, || {
            let now = tcp();
            now.iter().all(|c| c.len() == 1) && now != was
        });
        eventually("sources come again", 90, || knows("239.1.1.1") && knows("239.1.1.2"));
    }
}

/// Router 2 is the bootstrap router, and announces itself with Auto-RP for other groups.
#[test]
fn new_process_elections() {
    if !ready() {
        return;
    }
    let l = line();
    let conf = |i: usize| {
        let c = " bsr candidate-bsr priority 9 source address 10.255.0.2\n bsr candidate-rp source address 10.255.0.2\n bsr candidate-rp group 239.0.0.0/8\n \
            autorp announce 10.255.0.2 238.0.0.0/8\n autorp announce scope 31 interval 5 holdtime 30\n \
            autorp send-rp-discovery source address 10.255.0.2\n autorp send-rp-discovery scope 31 interval 5 holdtime 30\n";
        format!("{}router pim\n rp 10.255.0.2 224.0.1.0/24\n autorp discovery\n join-prune-interval 5\n{}exit\n", if_conf(false, ""), if i == 1 { c } else { "" })
    };
    let r: Vec<Host> = (0..3).map(|i| start(&l.ns[i], &conf(i))).collect();
    let rps = || r.iter().map(|r| r.show("show ip pim rp-info json")).collect::<Vec<_>>();
    eventually("all know the RPs", 200, || rps().iter().all(|s| s.contains("239.0.0.0/8") && s.contains("238.0.0.0/8")));
    let before = rps();
    let mut s = ["239.1.1.1", "238.1.1.1"].map(|g| Stream::new(&l, "10.0.1.2", g, None));
    std::thread::sleep(Duration::from_secs(10));
    all_in_turn("elections", false, &l, &r, &no_vrf, &mut s);
    assert_eq!(rps(), before);
    // Longer than all of it lasts without a word from the new process.
    std::thread::sleep(Duration::from_secs(if testnet::waiting_is_free() { 200 } else { 1 }));
    s.iter_mut().for_each(|s| s.check("much later"));
    assert_eq!(rps(), before);
}

/// Router 3 joins like a host: what its members want, and what it is told to.
#[test]
fn new_process_proxy() {
    if !ready() {
        return;
    }
    let l = line();
    let confs = [
        "interface e1\n ip pim\n ip pim hello 1\n ip igmp\nexit\n",
        "interface e0\n ip pim\n ip pim hello 1\n ip igmp\n ip igmp proxy\n ip igmp join-group 239.3.3.3\n ip igmp join-group 232.3.3.3 10.0.1.2\nexit\n\
         interface e1\n ip pim\n ip igmp\n ip mroute e0 239.5.5.5 10.0.3.2\nexit\nrouter pim\n ssmpingd 10.0.23.3\nexit\n",
    ];
    let r: Vec<Host> = l.ns[1..].iter().zip(confs).map(|(n, c)| start(n, c)).collect();
    let any = receiver(&l.h, "eth0", "239.1.1.1", None);
    let one = receiver(&l.h, "eth0", "232.1.1.1", Some("10.0.1.2"));
    let groups = || r[0].show("show ip igmp sources");
    let all = ["239.1.1.1", "232.1.1.1", "239.3.3.3", "232.3.3.3"];
    eventually("all are joined", 40, || all.iter().all(|g| groups().contains(g)));
    std::thread::sleep(Duration::from_secs(10));
    let before = (Instant::now(), ages(&r, false, &no_vrf));
    assert!(before.1.keys().any(|k| k.contains("239.3.3.3")), "{:?}", before.1);
    let mut ears = Ears::new(false, &l.ns[1..]);
    for i in [1, 0, 1] {
        r[i].replace(&frr_pim::PIM);
        // A new querier would ask at once, and an old one forget who does not answer.
        for _ in 0..4 {
            std::thread::sleep(Duration::from_secs(if testnet::waiting_is_free() { 80 } else { 2 }));
            older(&before, &ages(&r, false, &no_vrf));
        }
        ears.check();
    }
    drop((any, one));
    eventually("two are left", 40, || all.map(|g| groups().contains(g)) == [false, false, true, true]);
    r[1].conf("interface e0\n no ip igmp join-group 239.3.3.3\n");
    eventually("one is left", 40, || all.map(|g| groups().contains(g)) == [false, false, false, true]);
    assert!(r[1].show("show ip mroute").contains("STATIC") && r[1].show("show ip ssmpingd").contains("10.0.23.3"));
}

/// The neighbors would stay for more than a minute without BFD. Its sessions go on.
#[test]
fn new_process_bfd() {
    if !ready() {
        return;
    }
    for v6 in [false, true] {
        let ns = [Ns::new("a"), Ns::new("b")];
        let sw = switch("sw", &[(&ns[0], "e0", "10.0.0.1/24 2001:db8::1/64"), (&ns[1], "e0", "10.0.0.2/24 2001:db8::2/64")]);
        let ip = if v6 { "ipv6" } else { "ip" };
        let conf = format!("interface e0\n {ip} pim\n {ip} pim hello 20 100\n {ip} pim bfd\nexit\n");
        let r: Vec<Host> = ns.iter().map(|n| Host::start(n, &[&bfd::MODULE, &frr_pim::PIM, &frr_pim::PIM6], &conf)).collect();
        let sessions = || r.iter().map(|r| r.show("show bfd peers json")).map(|s| serde_json::from_str::<Value>(&s).unwrap()).collect::<Vec<_>>();
        let up = || sessions().iter().all(|s| s[0]["status"] == "up");
        eventually("the sessions are up", 60, up);
        std::thread::sleep(Duration::from_secs(5));
        let before = (Instant::now(), ages(&r, v6, &no_vrf));
        let same = |what: &str| {
            std::thread::sleep(Duration::from_secs(5));
            older(&before, &ages(&r, v6, &no_vrf));
            let age = before.0.elapsed().as_secs();
            assert!(sessions().iter().all(|s| s[0]["status"] == "up" && s[0]["uptime"].as_u64() >= Some(age)), "{what}: {:?}", sessions());
        };
        for x in &r {
            x.replace(module(v6));
            same("PIM");
        }
        if bfd::MODULE.handover_format() != 0 {
            for x in &r {
                x.replace(&bfd::MODULE);
                same("BFD");
            }
        }
        sw.sh("ip link set p0 nomaster; ip link set p1 nomaster");
        let c = format!("show {ip} pim neighbor json");
        let alone = |r: &Host| serde_json::from_str::<Value>(&r.show(&c)).unwrap()["e0"].as_object().is_none_or(|o| o.is_empty());
        eventually("neither has the neighbor", 8, || r.iter().all(alone));
        sw.sh("ip link set p0 master br0; ip link set p1 master br0");
        eventually("they find each other again", 60, || !r.iter().any(alone) && up());
    }
}

/// Two routers with the same hosts and the same source: only one forwards. First they get new
/// processes, then the service that lets them know about each other does.
#[test]
fn new_process_mlag() {
    if !ready() {
        return;
    }
    for v6 in [false, true] {
        let p = Pairs::new(v6);
        let (ip, r) = (p.ip, &p.r);
        let g = if v6 { "ff3e::1" } else { "232.1.1.1" };
        let mut s = Stream::between(&p.s, &p.h, &p.src, g, Some(&p.src));
        let upstream = |r: &Host| r.show(&format!("show {ip} pim mlag upstream json"));
        let decided = || upstream(&r[0]).contains("\"df\":true") && upstream(&r[0]).contains("\"peer\"") && upstream(&r[1]).contains("\"df\":false");
        eventually("it is decided", 20, decided);
        std::thread::sleep(Duration::from_secs(10));
        s.begin();
        let mut same = |what: &str| {
            for _ in 0..3 {
                std::thread::sleep(Duration::from_secs(if testnet::waiting_is_free() { 3 } else { 1 }));
                s.check(what);
                assert!(decided(), "{what}: {}{}", upstream(&r[0]), upstream(&r[1]));
            }
        };
        for (i, x) in r.iter().enumerate() {
            x.replace(module(v6));
            same(&format!("router {}", i + 1));
            x.try_replace(module(v6), || Err("it fails".into())).unwrap_err();
            same("failed");
        }
        let mut keep = vec![];
        for i in [0, 1] {
            keep.push(p.serve(i));
            same(&format!("service of router {}", i + 1));
            r[i].replace(module(v6));
            same("both");
        }
    }
}
