//! Another process goes on where this one stops.

use super::*;
use module_api::handover::{self as host, Out as Writer, Record};
use rib_api::{Labels, NextHopStatus, RedistributedRoute};
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};
use std::os::fd::OwnedFd;

/// Changes a new engine before it takes over, and returns what happens to it first.
pub(super) type Services = Box<dyn Fn(&mut Engine, &Sender<Event>) -> Vec<Event>>;

const SWITCH: &str = "BGP_TEST_HANDOVER";
/// Replace the engine after every step of every test: see `every_step`.
pub(super) static ALWAYS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::var_os(SWITCH).is_some());

/// Any value of a record.
#[derive(Clone, PartialEq, Debug)]
enum Val {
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

/// Where two values differ. Points of time are the same if there is hardly a difference.
fn differ(a: &Val, b: &Val, at: &str) -> Option<String> {
    let all = |x: &[Val], y: &[Val]| {
        let n = (x.len() != y.len()).then(|| format!("{at}: {} and {} elements: {x:?} | {y:?}", x.len(), y.len()));
        n.or_else(|| x.iter().zip(y).enumerate().find_map(|(i, (x, y))| differ(x, y, &format!("{at}.{i}"))))
    };
    match (a, b) {
        (Val::Num(x), Val::Num(y)) if *x > 1_000_000_000 && *y > 1_000_000_000 && (x - y).abs() < 10_000_000 => None,
        (Val::List(x), Val::List(y)) => all(x, y),
        (Val::Map(x), Val::Map(y)) => {
            let keys = |m: &[(Val, Val)]| Val::List(m.iter().map(|x| x.0.clone()).collect());
            // Part of a point of time, and what belongs to the process rather than the engine.
            let skip = |k: &Val| matches!(k, Val::Text(k) if k == "nanos" || k == "debug");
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
        Resting { peer: self.id, epoch: self.epoch, fd: some_fd(), read: vec![255, self.id as u8], slow: 3, queue, at }
    }
}

/// All records, and the same with their kind and number of descriptors to look at.
fn records(e: &Engine, rest: Vec<Resting>) -> (Vec<(String, Val, usize)>, host::In) {
    let (out, input) = host::pair(1).unwrap();
    let (mut to, pieces) = out.detached();
    e.export(&mut to, rest, vec![(None, some_fd())]).unwrap();
    to.flush().unwrap();
    drop(to);
    let copy = |mut out: Writer, pieces| {
        std::thread::spawn(move || {
            out.pass_on(pieces).unwrap();
            out.finish().unwrap()
        })
    };
    let t = copy(out, pieces);
    let mut first = input().unwrap();
    let mut all: Vec<Record> = vec![];
    while let Some(r) = first.next().unwrap() {
        all.push(r);
    }
    drop(t);
    let seen = all.iter().map(|r| (r.kind().to_string(), r.get().unwrap(), r.fds.len())).collect();
    let (out, input) = host::pair(1).unwrap();
    let (mut to, pieces) = out.detached();
    // As if a version had written it that knows more.
    to.put("?later", &1).unwrap();
    for r in &all {
        let fds: Vec<_> = r.fds.iter().map(std::os::fd::AsFd::as_fd).collect();
        to.put_with(r.kind(), &r.get::<Val>().unwrap(), &fds).unwrap();
    }
    to.flush().unwrap();
    drop(to);
    let _ = copy(out, pieces);
    (seen, input().unwrap())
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

/// What a RIB tells of what this engine knows from it.
fn told_again(e: &Engine) -> Vec<RibEvent> {
    let mut v: Vec<RibEvent> = vec![RibEvent::LabelBindings(e.labels.bound.iter().map(|(p, l)| (*p, *l)).collect())];
    v.extend(e.vrfs.values().cloned().map(RibEvent::Vrf));
    v.extend(e.ifaces.values().cloned().map(RibEvent::Interface));
    let mut vrfs = BTreeSet::new();
    for x in e.insts.iter().filter(|x| vrfs.insert(x.vrf.0)) {
        let route = |(p, r): (&Prefix, &(rib_api::Proto, u32, Option<IpAddr>, u8))| RedistributedRoute {
            prefix: rib_api::Prefix::new(p.addr, p.len),
            proto: r.0,
            route: Some(RouteAttrs::new(NextHopGroup::new(r.2.map(NextHop::gateway).into_iter().collect(), false), r.3).metric(r.1)),
        };
        v.push(RibEvent::Redistribute { vrf: x.vrf, routes: x.rib_routes.iter().map(route).collect() });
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
    v
}

impl Net {
    /// The session layer goes on with a session.
    pub(super) fn adopted(&mut self, l: Live) {
        let s = self.sims.values_mut().find(|s| s.id == l.peer && s.epoch == l.epoch).expect("a session");
        assert_eq!((l.read, l.slow, l.at), (vec![255, l.peer as u8], 3, 0));
        assert_eq!(*l.families.lock().unwrap(), l.neg.families);
        assert_eq!((&l.neg.opens, &l.neg.addpath_rx), (&s.neg.opens, &s.neg.addpath_rx));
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
        self.work();
        let rest = |n: &Net| n.up_sims().iter().map(|s| s.resting(vec![], 0)).collect::<Vec<_>>();
        let (before, mut from) = records(&self.e, rest(self));
        let m = self.rib.clone();
        let known = m.as_ref().map(|m| m.begin(&self.e));
        let (mut e, h) = Engine::new(m.clone().map(|r| r as _));
        e.tree = self.e.tree.clone();
        let later = self.services.as_ref().map_or(vec![], |f| f(&mut e, &h.tx));
        let (conf, _) = e.tree.compile().unwrap();
        e.adopt(conf, &mut from).unwrap();
        let refs = |e: &Engine| {
            let sets: Vec<_> = e.store.iter().map(|(i, x)| (i, e.store.refs(i), x.nh)).collect();
            let hops: Vec<_> = e.nhs.list.iter().enumerate().filter(|n| n.1.refs > 0).map(|(i, n)| (i, n.refs)).collect();
            let fibs: Vec<_> = e.fibs.list.iter().enumerate().filter(|f| f.1 .0.is_some()).map(|(i, f)| (i, f.1)).collect();
            (sets, hops, fibs)
        };
        assert_eq!(refs(&self.e), refs(&e), "references");
        let count = |e: &Engine| e.live_peers().map(|p| (p.id, p.count.map(|c| (c.paths, c.filtered)))).collect::<Vec<_>>();
        assert_eq!(count(&self.e), count(&e));
        let again = told_again(&self.e);
        let old = std::mem::replace(&mut self.e, e);
        let mut started = std::mem::take(&mut self.started);
        self.ctl = h.ctl;
        drop(old);
        self.e.go(later.into());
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
        let (after, _) = records(&self.e, rest(self));
        let kinds = |r: &[(String, Val, usize)]| r.iter().map(|r| (r.0.clone(), r.2)).collect::<Vec<_>>();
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
