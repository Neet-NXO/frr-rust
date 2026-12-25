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
    fn new(l: &Line, src: &str, group: &str, source: Option<&str>, every: Duration) -> Stream {
        let got = Arc::new(Mutex::new(vec![]));
        let g = got.clone();
        let rcv = listener(&l.h, "eth0", group, source, move |n| g.lock().unwrap().push((n, Instant::now())));
        // Only few would wait for the tree.
        std::thread::sleep(Duration::from_secs(3));
        Stream { snd: stream(&l.s, "eth0", src, group, every), _rcv: rcv, got, checked: 0 }
    }
    /// What is sent from now on counts.
    fn from_now(&mut self) {
        self.checked = self.snd.count();
        self.got.lock().unwrap().clear();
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
    streams.iter_mut().for_each(Stream::from_now);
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

const FAST: Duration = Duration::from_micros(500);

/// Sparse mode with an RP in the middle, for all sources and for one.
fn sparse(v6: bool) {
    if !ready() {
        return;
    }
    let l = line();
    let r: Vec<Host> = l.ns.iter().map(|n| start(n, &sm_conf(v6))).collect();
    let (src, g, sg) = if v6 { ("2001:db8:1::2", "ff0e::1234", "ff3e::8000:1") } else { ("10.0.1.2", "239.1.1.1", "232.1.1.1") };
    let mut s = [Stream::new(&l, src, g, None, FAST), Stream::new(&l, src, sg, Some(src), FAST)];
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
