//! Another process goes on where this one stops.

use super::*;
use crate::engine::rejoin::Known;
use module_api::handover::{self as host, Out as Writer};
use rib_api::{Labels, NextHopStatus, RedistributedRoute};
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};
use std::os::fd::OwnedFd;

/// Attaches a new engine to other services before it takes over.
pub(super) type Services = Box<dyn Fn(&mut Engine, &Sender<Event>)>;

const SWITCH: &str = "BGP_TEST_HANDOVER";
/// Replace the engine after every step of every test: see `every_step`.
pub(super) static ALWAYS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::var_os(SWITCH).is_some());

/// Any value of a record.
#[derive(Clone, PartialEq, Debug)]
pub(super) enum Val {
    Nil,
    Bool(bool),
    Num(i128),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    List(Vec<Val>),
    Map(Vec<(Val, Val)>),
}

impl<'a> serde::Deserialize<'a> for Val {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Val, D::Error> {
        struct V;
        impl<'a> Visitor<'a> for V {
            type Value = Val;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("anything")
            }
            fn visit_unit<E>(self) -> Result<Val, E> {
                Ok(Val::Nil)
            }
            fn visit_bool<E>(self, v: bool) -> Result<Val, E> {
                Ok(Val::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Val, E> {
                Ok(Val::Num(v as i128))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Val, E> {
                Ok(Val::Num(v as i128))
            }
            fn visit_f32<E>(self, v: f32) -> Result<Val, E> {
                Ok(Val::Float(v as f64))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Val, E> {
                Ok(Val::Float(v))
            }
            fn visit_str<E>(self, v: &str) -> Result<Val, E> {
                Ok(Val::Text(v.into()))
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Val, E> {
                Ok(Val::Bytes(v.into()))
            }
            fn visit_seq<A: SeqAccess<'a>>(self, mut a: A) -> Result<Val, A::Error> {
                let mut v = vec![];
                while let Some(x) = a.next_element()? {
                    v.push(x);
                }
                Ok(Val::List(v))
            }
            fn visit_map<A: MapAccess<'a>>(self, mut a: A) -> Result<Val, A::Error> {
                let mut v = vec![];
                while let Some(x) = a.next_entry()? {
                    v.push(x);
                }
                Ok(Val::Map(v))
            }
        }
        d.deserialize_any(V)
    }
}

/// Where two values differ.
fn differ(a: &Val, b: &Val, at: &str) -> Option<String> {
    let all = |x: &[Val], y: &[Val]| {
        let n = (x.len() != y.len()).then(|| format!("{at}: {} and {} elements: {x:?} | {y:?}", x.len(), y.len()));
        n.or_else(|| x.iter().zip(y).enumerate().find_map(|(i, (x, y))| differ(x, y, &format!("{at}.{i}"))))
    };
    match (a, b) {
        (Val::List(x), Val::List(y)) => all(x, y),
        (Val::Map(x), Val::Map(y)) => {
            let keys = |m: &[(Val, Val)]| Val::List(m.iter().map(|x| x.0.clone()).collect());
            // This belongs to the process rather than the engine.
            let skip = |k: &Val| matches!(k, Val::Text(k) if k == "debug");
            differ(&keys(x), &keys(y), &format!("{at} keys")).or_else(|| x.iter().zip(y).filter(|(x, _)| !skip(&x.0)).find_map(|((k, x), (_, y))| differ(x, y, &format!("{at}.{k:?}"))))
        }
        _ => (a != b).then(|| format!("{at}: {a:?} | {b:?}")),
    }
}

fn some_fd() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

impl Sim {
    /// What the session layer says of its session.
    fn resting(&self, queue: Vec<Out>, at: usize) -> Resting {
        Resting { peer: self.id, epoch: self.epoch, fd: some_fd(), read: vec![255, self.id as u8], slow: 3, queue, at, more: None }
    }
}

/// Pass everything on, unless nobody wants it any more.
fn copy(mut out: Writer, pieces: std::sync::mpsc::Receiver<host::Piece>) {
    std::thread::spawn(move || out.pass_on(pieces).and_then(|()| out.finish()));
}

/// A record: its kind, what is in it, and its descriptors.
pub(super) type Seen = (String, Val, Arc<Vec<OwnedFd>>);

/// What `f` writes.
fn written(f: impl FnOnce(&mut Writer) -> Result<(), super::super::handover::Fail>) -> Vec<Seen> {
    let (out, input) = host::pair(1).unwrap();
    let (mut to, pieces) = out.detached();
    f(&mut to).unwrap();
    to.flush().unwrap();
    drop(to);
    copy(out, pieces);
    let mut from = input().unwrap();
    std::iter::from_fn(|| from.next().unwrap()).map(|r| (r.kind().to_string(), r.get().unwrap(), r.fds.into())).collect()
}

/// All that another process gets now, or before it with [`Net::early`].
fn records(n: &Net) -> Vec<Seen> {
    let rest = n.up_sims().iter().map(|s| s.resting(vec![], 0)).collect();
    written(|to| n.e.export(to, rest, vec![(None, some_fd())]))
}

/// For another engine to read.
fn feed(all: &[Seen]) -> host::In {
    let (out, input) = host::pair(1).unwrap();
    let (mut to, pieces) = out.detached();
    // As if a version had written it that knows more.
    to.put("?later", &1).unwrap();
    for (kind, v, fds) in all {
        to.put_with(kind, v, &fds.iter().map(std::os::fd::AsFd::as_fd).collect::<Vec<_>>()).unwrap();
    }
    to.flush().unwrap();
    drop(to);
    copy(out, pieces);
    input().unwrap()
}

impl serde::Serialize for Val {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Val::Nil => s.serialize_unit(),
            Val::Bool(b) => s.serialize_bool(*b),
            Val::Num(n) if *n < 0 => s.serialize_i64(*n as i64),
            Val::Num(n) => s.serialize_u64(*n as u64),
            Val::Float(f) => s.serialize_f64(*f),
            Val::Text(t) => s.serialize_str(t),
            Val::Bytes(b) => s.serialize_bytes(b),
            Val::List(l) => s.collect_seq(l),
            Val::Map(m) => s.collect_map(m.iter().map(|x| (&x.0, &x.1))),
        }
    }
}

/// What a RIB tells of what this engine knows from it, except what a new RIB has not told yet.
fn told_again(e: &Engine) -> Vec<RibEvent> {
    let bindings = if e.rejoin.until.is_some() { e.rejoin.bindings.clone() } else { e.labels.bound.iter().map(|(p, l)| (*p, *l)).collect() };
    let mut v = vec![RibEvent::LabelBindings(bindings)];
    v.extend(e.vrfs.values().cloned().map(RibEvent::Vrf));
    v.extend(e.ifaces.values().cloned().map(RibEvent::Interface));
    let mut vrfs = BTreeSet::new();
    for x in e.insts.iter().filter(|x| vrfs.insert(x.vrf.0)) {
        let route = |(p, r): (&Prefix, &(rib_api::Proto, u32, Option<IpAddr>, u8))| {
            let (tag, ifindex) = x.rib_more.get(p).copied().unwrap_or_default();
            let hop = (r.2.is_some() || ifindex != 0).then(|| NextHop { gateway: r.2, ifindex, ..NextHop::blackhole() });
            let route = RouteAttrs::new(NextHopGroup::new(hop.into_iter().collect(), false), r.3).metric(r.1);
            RedistributedRoute { prefix: rib_api::Prefix::new(p.addr, p.len), proto: r.0, route: Some(RouteAttrs { tag, ..route }) }
        };
        v.extend(x.rib_routes.iter().map(|r| RibEvent::Redistribute { vrf: x.vrf, routes: vec![route(r)] }));
    }
    v.extend(e.evpn.vnis.values().cloned().map(RibEvent::Vni));
    v.extend(e.evpn.segs.values().cloned().map(RibEvent::Segment));
    v.extend(e.evpn.macs.values().cloned().map(RibEvent::LocalMac));
    v.extend(e.srv6.locators.values().cloned().map(RibEvent::Locator));
    v.extend(e.ls.sids.values().cloned().map(RibEvent::StaticSid));
    // Those that it has answered.
    for n in e.nhs.list.iter().filter(|n| n.refs > 0 && scope::of(n.addr) == 0 && n.hops == n.gates.len()) {
        let hop = |g: &(Option<IpAddr>, u32)| NextHop { gateway: g.0, ifindex: g.1, ..NextHop::blackhole() };
        v.push(RibEvent::NextHop(NextHopStatus {
            vrf: e.insts[n.inst as usize].vrf,
            addr: n.addr,
            color: n.color,
            reachable: n.ok,
            connected: n.connected,
            metric: n.metric,
            ifindexes: Some(n.ifindex).filter(|i| *i != 0).into_iter().collect(),
            labels: if n.labeled { Labels::new(&[16]).unwrap() } else { Default::default() },
            nexthops: n.gates.iter().map(hop).collect(),
            distance: 0,
            prefix: n.resolved,
            gateways: vec![],
            learned: None,
        }));
    }
    v.extend(e.rejoin.late.values().cloned().map(RibEvent::NextHop));
    v.retain(|x| !Known::of(x).iter().any(|k| e.rejoin.unseen.contains(k)));
    v
}

impl Net {
    /// The session layer goes on with a session.
    pub(super) fn adopted(&mut self, l: Live) {
        let s = self.sims.values_mut().find(|s| s.id == l.peer && s.epoch == l.epoch).expect("a session");
        assert_eq!((l.read, l.slow, l.at), (vec![255, l.peer as u8], 3, 0));
        assert_eq!(*l.families.lock().unwrap(), l.neg.families);
        // Perhaps the test says that a lot is waiting.
        l.queued.fetch_add(s.queued.load(Relaxed), Relaxed);
        (s.rx, s.queued) = (l.out, l.queued);
        self.started.insert(l.peer, (l.conf, l.sess));
    }

    fn up_sims(&self) -> Vec<&Sim> {
        self.sims.values().filter(|s| self.e.peers.get(s.id as usize).and_then(|p| p.as_ref()).is_some_and(|p| p.epoch == s.epoch && p.sess.is_some())).collect()
    }

    /// An engine in another process goes on. Nobody notices, and it knows all that the old one did.
    pub(super) fn hand_over(&mut self) {
        if host::time::to_duration(self.e.start).is_zero() {
            return; // Before the start of the system: only a test does that.
        }
        self.e.evpn_tick();
        self.e.evpn.es.values_mut().for_each(|s| s.renew());
        self.work();
        // Perhaps some of it has been written a while ago.
        let mut all = std::mem::take(&mut self.early);
        all.extend(records(self));
        self.e.store.follow(false);
        let before = records(self);
        let m = self.rib.clone();
        let known = m.as_ref().map(|m| m.begin(&self.e));
        let (mut e, h) = Engine::new(m.clone().map(|r| r as _));
        e.tree = self.e.tree.clone();
        if let Some(f) = &self.services {
            f(&mut e, &h.tx);
        }
        let (conf, _) = e.tree.compile().unwrap();
        e.adopt(conf, &mut feed(&all)).unwrap();
        let refs = |e: &Engine| {
            let sets: Vec<_> = e.store.iter().map(|(i, x)| (i, e.store.refs(i), x.nh)).collect();
            let hops: Vec<_> = e.nhs.list.iter().enumerate().filter(|n| n.1.refs > 0).map(|(i, n)| (i, n.refs)).collect();
            let fibs: Vec<_> = e.fibs.list.iter().enumerate().filter(|f| f.1 .0.is_some()).map(|(i, f)| (i, f.1)).collect();
            (sets, hops, fibs)
        };
        assert_eq!(refs(&self.e), refs(&e), "references");
        let count = |e: &Engine| e.live_peers().map(|p| (p.id, p.count.map(|c| (c.paths, c.filtered)))).collect::<Vec<_>>();
        assert_eq!(count(&self.e), count(&e));
        let agreed = |e: &Engine| e.live_peers().filter_map(|p| p.sess.as_ref()).map(|s| format!("{:?}", s.neg)).collect::<Vec<_>>();
        assert_eq!(agreed(&self.e), agreed(&e));
        let again = told_again(&self.e);
        let old = std::mem::replace(&mut self.e, e);
        let mut started = std::mem::take(&mut self.started);
        self.ctl = h.ctl;
        drop(old);
        self.e.go(Default::default());
        self.control();
        if self.rib.is_some() {
            again.into_iter().for_each(|x| self.e.handle(Event::Rib(x)));
            let n = self.e.synced + 1;
            self.e.handle(Event::Rib(RibEvent::Synced(n)));
        }
        self.e.drain();
        std::mem::forget(h.tx);
        let heard = |n: &Net| n.sims.values().map(|s| (s.id, s.log.len(), s.eor.len(), s.refresh.len(), s.closed.is_some())).collect::<Vec<_>>();
        let was = heard(self);
        self.work();
        assert_eq!(was, heard(self), "a neighbour has got something");
        for (s, new) in started.values_mut().map(|s| &mut s.1).zip(self.started.values().map(|s| &s.1)) {
            // Only of interest at the beginning.
            (s.gr_restarting, s.gr_forwarding) = (new.gr_restarting, new.gr_forwarding);
        }
        assert_eq!(format!("{started:#?}"), format!("{:#?}", self.started));
        if let (Some(m), Some(known)) = (m, known) {
            m.end(&self.e, known);
        }
        let after = records(self);
        self.early = written(|to| self.e.export_attributes(to));
        self.e.store.follow(true);
        let kinds = |r: &[Seen]| r.iter().map(|r| (r.0.clone(), r.2.len())).collect::<Vec<_>>();
        assert_eq!(kinds(&before), kinds(&after));
        for (a, b) in before.iter().zip(&after) {
            assert_eq!(differ(&a.1, &b.1, &a.0), None);
        }
    }
}

/// All tests of the engine once more, with a new engine after every step.
#[test]
fn every_step() {
    if *ALWAYS {
        return;
    }
    let me = std::env::current_exe().unwrap();
    let r = std::process::Command::new(me).args(["engine::tests::", "--skip", "every_step"]).env(SWITCH, "1").output().unwrap();
    assert!(r.status.success(), "{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr));
}

/// What there is to hand over in a scenario with many kinds of it.
fn rich() -> Net {
    let m = Arc::new(rib::Mock::default());
    let mut n = Net::new(Some(m), &conf(&[11, 12, 2], "
 bgp dampening
 neighbor 10.0.0.12 capability dynamic
 address-family ipv4 unicast
  neighbor 10.0.0.11 soft-reconfiguration inbound
  neighbor 10.0.0.11 route-map IN in
  neighbor 10.0.0.12 addpath-tx-all-paths
  neighbor 10.0.0.2 default-originate
  aggregate-address 10.0.0.0/8
  network 192.0.2.0/24
rpki
 rpki cache tcp a 323 preference 1
exit
route-map IN permit 10
 set metric 7
"));
    for x in [11, 12, 2] {
        n.up_with(x, |o| o.addpath = vec![(V4Unicast, true, true)]);
    }
    for (x, p) in [(11, "10.1.0.0/16"), (12, "10.1.0.0/16"), (2, "10.2.0.0/16"), (11, "10.3.0.0/16")] {
        n.send(x, p, "");
        rib::nh(&mut n, 0, x, true, true, 0);
    }
    n.withdraw(11, "10.3.0.0/16");
    n.e.store.follow(false);
    n.early.clear();
    n
}

/// The records of a hand-over, changed by `f`, read by a new engine.
fn adopt(n: &Net, f: impl FnOnce(&mut Vec<Seen>)) -> Result<(Engine, Handle), String> {
    let mut all = records(n);
    f(&mut all);
    let (mut e, h) = Engine::new(Some(Arc::new(rib::Mock::default())));
    e.tree = n.e.tree.clone();
    let c = e.tree.compile().unwrap().0;
    e.adopt(c, &mut feed(&all)).map(|()| (e, h))
}

/// Whatever is missing or damaged: the new process says so, and the old one can go on.
#[test]
fn damaged_records() {
    let n = rich();
    let kinds: Vec<String> = records(&n).into_iter().map(|r| r.0).collect();
    assert!(adopt(&n, |_| {}).is_ok());
    let mut refused = BTreeSet::new();
    for (i, k) in kinds.iter().enumerate() {
        if adopt(&n, |r| drop(r.remove(i))).is_err() {
            refused.insert(k.as_str());
        }
        assert!(adopt(&n, |r| r[i].0 = "new".into()).is_err(), "{k}");
        // The same once more.
        let _ = adopt(&n, |r| r.insert(i, r[i].clone()));
    }
    for k in ["attributes", "group", "installed", "instances", "neighbor", "next hops", "table"] {
        assert!(refused.contains(k), "{k}: {refused:?}");
    }
    n.finish();
}

/// Numbers of things that are not there.
#[test]
fn numbers_out_of_range() {
    let n = rich();
    fn numbers(v: &mut Val, f: &mut impl FnMut(&mut i128)) {
        match v {
            Val::Num(n) => f(n),
            Val::List(l) => l.iter_mut().for_each(|v| numbers(v, f)),
            Val::Map(m) => m.iter_mut().for_each(|v| numbers(&mut v.1, f)),
            _ => {}
        }
    }
    let mut total = 0;
    let count = |r: &mut Vec<Seen>, total: &mut usize| r.iter_mut().for_each(|r| numbers(&mut r.1, &mut |_| *total += 1));
    let _ = adopt(&n, |r| count(r, &mut total));
    // An error or not, but no panic.
    for k in 0..total {
        let mut at = 0;
        let _ = adopt(&n, |r| r.iter_mut().for_each(|r| numbers(&mut r.1, &mut |n| {
            if at == k {
                *n = [77, 60_000][k % 2];
            }
            at += 1;
        })));
    }
    n.finish();
}

fn rules(r: &mut [Seen]) -> &mut Val {
    let Val::Map(m) = &mut r[0].1 else { panic!() };
    &mut m.iter_mut().find(|x| x.0 == Val::Text("rules".into())).unwrap().1
}

/// What an earlier version has written. Fields may be added, but these stay as they are: this
/// file is not to be written again (with BGP_TEST_RECORD=1) but for a new format.
#[test]
fn the_format_stays() {
    let n = rich();
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/src/engine/tests/handover.hex");
    if std::env::var_os("BGP_TEST_RECORD").is_some() {
        let all: Vec<_> = records(&n).into_iter().map(|r| (r.0, r.1, r.2.len())).collect();
        let hex: String = rmp_serde::to_vec(&all).unwrap().iter().map(|b| format!("{b:02x}")).collect();
        let lines: Vec<&str> = hex.as_bytes().chunks(120).map(|l| std::str::from_utf8(l).unwrap()).collect();
        std::fs::write(file, lines.join("\n") + "\n").unwrap();
    }
    let hex: Vec<u8> = std::fs::read(file).unwrap().into_iter().filter(|b| *b != b'\n').collect();
    let bytes: Vec<u8> = hex.chunks(2).map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap()).collect();
    let old: Vec<(String, Val, usize)> = rmp_serde::from_slice(&bytes).unwrap();
    let mut old: Vec<Seen> = old.into_iter().map(|r| (r.0, r.1, Arc::new((0..r.2).map(|_| some_fd()).collect()))).collect();
    // Other rules are another matter (see other_rules).
    *rules(&mut old) = rules(&mut records(&n)).clone();
    let (e, _) = adopt(&n, |r| *r = old.clone()).unwrap();
    let rest = e.live_peers().map(|p| Resting { peer: p.id, epoch: p.epoch, fd: some_fd(), read: vec![255, p.id as u8], slow: 3, queue: vec![], at: 0, more: None });
    let new = written(|to| e.export(to, rest.collect(), vec![(None, some_fd())]));
    /// Without what the later version adds.
    fn known(new: &Val, old: &Val) -> Val {
        match (new, old) {
            (Val::Map(n), Val::Map(o)) => {
                let of = |k: &Val, o: &Val| Some((k.clone(), known(&n.iter().find(|x| x.0 == *k)?.1, o)));
                Val::Map(o.iter().filter_map(|(k, o)| of(k, o)).collect())
            }
            (Val::List(n), Val::List(o)) if n.len() == o.len() => Val::List(n.iter().zip(o).map(|(n, o)| known(n, o)).collect()),
            _ => new.clone(),
        }
    }
    // The new one waits for what the RIB tells.
    for (kind, o, _) in old.iter().filter(|r| r.0 != "rejoin") {
        let found = new.iter().filter(|r| r.0 == *kind).map(|r| differ(o, &known(&r.1, o), kind));
        assert!(found.clone().any(|d| d.is_none()), "{kind}: {:?}", found.collect::<Vec<_>>());
    }
}

/// The new program would work out something else from the same routes.
#[test]
fn other_rules() {
    let mut n = rich();
    let has = |n: &Net| n.sims.values().map(|s| (s.id, s.adj.clone())).collect::<Vec<_>>();
    let all = has(&n);
    let (e, h) = adopt(&n, |r| *rules(r) = Val::Num(0)).unwrap();
    (n.e, n.ctl) = (e, h.ctl);
    n.log(12);
    n.e.go(Default::default());
    n.control();
    n.work();
    // Everything once more, and nothing is withdrawn.
    assert_eq!(has(&n), all);
    let log = n.log(12);
    assert!(log.len() >= all.iter().find(|s| s.0 == n.sims[&12].id).unwrap().1.len() && log.iter().all(|l| l.starts_with('+')), "{log:?}");
}
