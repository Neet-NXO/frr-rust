//! The engine and the policies with simulated servers, in simulated time.

use crate::config::tests::{change, read};
use crate::config::{Config, PolicyKey};
use crate::handover;
use crate::manager::Conn;
use crate::packet::*;
use crate::pcep::{Engine, Out, Server, State};
use crate::policy::{PathKey, Policies};
use proto_rt::records::{golden, handed, records, Records};
use proto_rt::{Rng, Sock};
use rib_api::Labels;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};
use ted_api::{Node, NodeId, Origin, Topology, View};

thread_local! {
    /// After every step a new process takes the place of the one that has made it. If that
    /// has done nothing, it is only every tenth, which are counted here.
    static HANDOVERS: Cell<Option<u32>> = const { Cell::new(None) };
}

struct Sim {
    conf: Config,
    engine: Engine,
    policies: Policies,
    now: Instant,
    /// What servers that can be reached have received.
    got: BTreeMap<&'static str, Vec<Message>>,
    connected: BTreeSet<String>,
}

const CONF: &str = "segment-routing
traffic-eng
segment-list A
index 1 mpls label 16010
index 2 mpls label 16020
exit
policy color 1 endpoint 1.1.1.1
name one
binding-sid 1111
candidate-path preference 100 name fix explicit segment-list A
candidate-path preference 200 name dyn dynamic
bandwidth 5000 required
metric bound msd 8 required computed
affinity exclude-any 0x0000000f
objective-function mcp required
exit
exit
pcep
pce P
address ip 10.0.0.1
pce-initiated
exit
pce Q
address ip 10.0.0.2
pce-initiated
exit
pcc
peer P precedence 10
";
const STATEFUL: Option<u32> = Some(CAN_UPDATE | CAN_INITIATE);

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn key(preference: u32) -> PathKey {
    PathKey { policy: PolicyKey { endpoint: ip("1.1.1.1"), color: 1 }, preference }
}
fn open(keepalive: u8, dead: u8, stateful: Option<u32>) -> Message {
    let can = Capabilities { stateful, segments: Some((0, 10)), ..Default::default() };
    Message::new(OPEN, [Body::Open { keepalive, dead, session: 1, can }.into()])
}
fn alive() -> Message {
    Message::new(KEEPALIVE, [])
}
fn hops(v: &[u32]) -> Vec<Hop> {
    v.iter().map(|l| Hop::label(*l)).collect()
}
fn error(m: &Message) -> Option<(u8, u8)> {
    m.objects.iter().find_map(|o| if let Body::Error(t, v) = o.body { Some((t, v)) } else { None })
}
fn lsp(m: &Message) -> Lsp {
    m.objects.iter().find_map(|o| if let Body::Lsp(l) = &o.body { Some(l.clone()) } else { None }).unwrap()
}
fn route(m: &Message) -> Vec<Hop> {
    m.objects.iter().find_map(|o| if let Body::Route(l) = &o.body { Some(l.clone()) } else { None }).unwrap()
}
/// The number of the change that a report is about.
fn change_id(m: &Message) -> u32 {
    m.objects.iter().find_map(|o| if let Body::Change { id, .. } = o.body { Some(id) } else { None }).unwrap()
}
fn request_id(m: &Message) -> u32 {
    m.objects.iter().find_map(|o| if let Body::Request { id } = o.body { Some(id) } else { None }).unwrap()
}
fn reply(id: u32, labels: &[u32]) -> Message {
    Message::new(REPLY, [Body::Request { id }.into(), Body::Route(hops(labels)).into()])
}
fn update(id: u32, path: u32, delegated: bool, labels: &[u32]) -> Message {
    Message::new(UPDATE, [Body::Change { id, remove: false }.into(), Body::Lsp(Lsp { id: path, delegated, ..Lsp::default() }).into(), Body::Route(hops(labels)).into()])
}
fn create(id: u32, name: &str, color: Option<u32>, labels: &[u32]) -> Message {
    let lsp = Lsp { name: Some(name.into()), binding_sid: Some(2222), ..Lsp::default() };
    let first = [Body::Change { id, remove: false }, Body::Lsp(lsp), Body::Ends(ip("10.0.0.9"), ip("9.9.9.9")), Body::Route(hops(labels))];
    Message::new(INITIATE, first.into_iter().chain(color.map(Body::Color)).map(Object::from))
}
fn remove(id: u32, path: u32) -> Message {
    Message::new(INITIATE, [Body::Change { id, remove: true }.into(), Body::Lsp(Lsp { id: path, delegated: true, ..Lsp::default() }).into()])
}

impl Sim {
    fn new(conf: &str, servers: &[&'static str]) -> Sim {
        let mut s = Sim {
            conf: read(conf),
            engine: Engine::new(Rng::new(7)),
            policies: Policies::default(),
            now: Instant::now(),
            got: servers.iter().map(|s| (*s, vec![])).collect(),
            connected: BTreeSet::new(),
        };
        s.engine.router(Some(ip("10.0.0.9")), None, s.now);
        s.settle();
        s.configure("");
        s
    }

    fn configure(&mut self, text: &str) {
        change(&mut self.conf, &format!("segment-routing\ntraffic-eng\n{text}"));
        self.engine.configure(self.servers(), self.now);
        self.apply();
        self.settle();
    }

    fn servers(&self) -> BTreeMap<String, Server> {
        let p = &self.conf.pcep;
        let servers = p.peers.iter().map(|(n, precedence)| {
            let s = &p.servers[n];
            (n.clone(), Server { address: s.address.unwrap(), port: s.port, precedence: *precedence, msd: p.msd(), options: p.options(s) })
        });
        servers.collect()
    }

    /// Everything that is handed over, with some socket for each connection.
    fn conns(&self) -> BTreeMap<String, Conn> {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let conn = |n: &String| (n.clone(), Conn { sock: Sock::from_fd(s.try_clone().unwrap().into(), false, 0), token: 0, connecting: false, out: vec![1, 2] });
        self.connected.iter().map(conn).collect()
    }
    fn records(&self, view: &View) -> Records {
        records(|to| handover::write(to, &self.engine, &self.policies, &self.conns(), view))
    }

    /// Another process goes on. It has nothing to say, neither to servers nor to the RIB.
    fn replace(&mut self) {
        let nothing = View::default();
        let mut new = Sim { conf: self.conf.clone(), engine: Engine::new(Rng::new(8)), policies: Policies::default(), now: self.now, got: std::mem::take(&mut self.got), connected: self.connected.clone() };
        let mut conns = BTreeMap::new();
        let mut i = handed(|to| handover::write(to, &self.engine, &self.policies, &self.conns(), &nothing));
        handover::read(&mut i, &new.conf, new.servers(), &mut new.engine, &mut new.policies, &mut conns).unwrap();
        assert!(conns.keys().eq(&self.connected) && conns.values().all(|c| c.out == [1, 2]));
        assert_eq!(new.records(&nothing), self.records(&nothing));
        new.engine.configure(new.servers(), new.now);
        new.policies.refresh(&new.conf);
        new.engine.update(new.policies.paths(), new.now);
        assert!(new.engine.out.is_empty() && new.policies.out.is_empty(), "{:?} {:?}", new.engine.out, new.policies.out);
        *self = new;
    }

    /// What the manager does after a change of the paths. All policies with a path are up.
    fn apply(&mut self) {
        self.policies.refresh(&self.conf);
        let keys: Vec<PolicyKey> = self.policies.list.keys().copied().collect();
        keys.into_iter().for_each(|k| self.policies.usable(k, true));
        self.engine.update(self.policies.paths(), self.now);
    }

    fn settle(&mut self) {
        let mut idle = true;
        loop {
            let out = std::mem::take(&mut self.engine.out);
            if out.is_empty() {
                let n = HANDOVERS.get();
                HANDOVERS.set(n.map(|n| n + 1));
                // Not before there is a configuration.
                if n.is_some_and(|n| !idle || n % 10 == 0) && self.engine.peers.keys().eq(self.servers().keys()) {
                    self.replace();
                }
                return;
            }
            idle = false;
            let mut changed = false;
            for o in out {
                match o {
                    Out::Connect(n) if self.got.contains_key(n.as_str()) => {
                        assert!(self.connected.insert(n.clone()));
                        self.engine.connected(&n, "10.0.0.8:9".parse().ok(), self.now);
                    }
                    Out::Connect(n) => self.engine.closed(&n, self.now),
                    Out::Disconnect(n) => drop(self.connected.remove(&n)),
                    Out::Send(n, data) => {
                        assert!(self.connected.contains(&n));
                        self.got.get_mut(n.as_str()).unwrap().push(Message::decode(&data).unwrap());
                    }
                    o => {
                        changed = true;
                        match o {
                            Out::Give(k, h, n) => self.policies.give(k, h, &n),
                            Out::Create(k, c) => self.policies.create(k, c),
                            Out::Remove(k) => self.policies.remove(&k),
                            _ => self.policies.forget(),
                        }
                    }
                }
            }
            if changed {
                self.apply();
            }
        }
    }

    fn tell(&mut self, name: &str, m: Message) {
        self.engine.received(name, &m.encode(), self.now);
        self.settle();
    }

    /// Let time pass. Servers that are up send keepalives.
    fn wait(&mut self, secs: u64) {
        self.wait_silent(secs, &[]);
    }
    fn wait_silent(&mut self, secs: u64, silent: &[&str]) {
        let end = self.now + Duration::from_secs(secs);
        loop {
            let step = self.now + Duration::from_secs(1);
            while self.engine.deadline().is_some_and(|d| d <= step.min(end)) {
                self.now = self.engine.deadline().unwrap().max(self.now);
                self.engine.tick(self.now);
                self.settle();
            }
            if step > end {
                self.now = end;
                return;
            }
            self.now = step;
            for n in self.connected.clone() {
                if self.engine.peers[&n].state == State::Up && !silent.contains(&n.as_str()) {
                    self.tell(&n, alive());
                }
            }
        }
    }

    /// What a server has received, without keepalives.
    fn take(&mut self, name: &str) -> Vec<Message> {
        let all = std::mem::take(self.got.get_mut(name).unwrap());
        all.into_iter().filter(|m| m.kind != KEEPALIVE).collect()
    }
    fn up(&mut self, name: &str, stateful: Option<u32>) -> Vec<Message> {
        self.tell(name, open(30, 120, stateful));
        self.tell(name, alive());
        assert_eq!(self.engine.peers[name].state, State::Up);
        let mut m = self.take(name);
        assert_eq!(m.remove(0).kind, OPEN);
        m
    }
    /// With a path from P for the dynamic candidate. Its number is 2.
    fn computed() -> Sim {
        let mut s = Sim::new(CONF, &["P", "Q"]);
        let m = s.up("P", STATEFUL);
        let id = request_id(m.iter().find(|m| m.kind == REQUEST).unwrap());
        s.tell("P", reply(id, &[17, 18]));
        s.take("P");
        s
    }
    fn best(&self) -> Option<Labels> {
        let p = self.policies.list.get(&key(0).policy)?;
        Labels::new(&p.candidates[&p.best?].hops.iter().map(|h| h.label.unwrap()).collect::<Vec<_>>())
    }
    fn state(&self, name: &str) -> State {
        self.engine.peers[name].state
    }
}

fn labels(v: &[u32]) -> Option<Labels> {
    Labels::new(v)
}

#[test]
fn a_session_with_a_path() {
    let mut s = Sim::new(CONF, &["P"]);
    let m = s.up("P", STATEFUL);
    // What is configured is reported, then what is not known is asked for.
    let kinds: Vec<u8> = m.iter().map(|m| m.kind).collect();
    assert_eq!(kinds, [REPORT, REQUEST, REPORT]);
    let l = lsp(&m[0]);
    assert_eq!((l.id, l.sync, l.delegated, l.status, l.name.as_deref()), (1, true, false, Status::Active as u8, Some("one-fix")));
    assert_eq!((l.ends, l.binding_sid), (Some((ip("10.0.0.9"), ip("1.1.1.1"))), Some(1111)));
    assert_eq!(route(&m[0]), hops(&[16010, 16020]));
    let end = lsp(&m[2]);
    assert_eq!((end.id, end.sync), (0, false));
    let want = [
        Body::Request { id: 1 }.required(true),
        Body::Ends(ip("10.0.0.9"), ip("1.1.1.1")).required(true),
        Body::Affinity([15, 0, 0]).required(true),
        Body::Bandwidth(5000.0).required(true),
        Body::Metric { kind: 11, bound: true, computed: true, value: 8.0 }.required(true),
        Body::Function(1).required(true),
    ];
    assert_eq!(m[1].objects, want);
    assert_eq!(s.best(), labels(&[16010, 16020]));

    s.tell("P", reply(1, &[17, 18]));
    assert_eq!(s.best(), labels(&[17, 18]));
    let m = s.take("P");
    // The new one is up, the other one is not any more.
    let new = m.iter().find(|m| lsp(m).id == 2).unwrap();
    let l = lsp(new);
    assert!(l.delegated && l.active && !l.created && !l.sync);
    assert_eq!((l.status, change_id(new), route(new)), (Status::Active as u8, 0, hops(&[17, 18])));
    assert!(new.objects.contains(&Body::Bandwidth(5000.0).required(true)));
    assert_eq!(lsp(m.iter().find(|m| lsp(m).id == 1).unwrap()).status, Status::Down as u8);
    assert_eq!(m.len(), 2);
    s.wait(1000);
    assert_eq!(s.take("P"), []);
}

#[test]
fn updates() {
    let mut s = Sim::computed();
    s.tell("P", update(5, 2, true, &[19]));
    assert_eq!(s.best(), labels(&[19]));
    let m = s.take("P");
    assert_eq!(m.iter().map(|m| (change_id(m), lsp(m).status)).collect::<Vec<_>>(), [(5, Status::Down as u8), (5, Status::Active as u8)]);
    // The same again is answered, too.
    s.tell("P", update(6, 2, true, &[19]));
    assert_eq!(s.take("P").iter().map(change_id).collect::<Vec<_>>(), [6, 6]);
    // Away, and it is not asked for again.
    s.tell("P", update(7, 2, true, &[]));
    assert_eq!(s.best(), labels(&[16010, 16020]));
    s.wait(300);
    let m = s.take("P");
    assert!(m.iter().all(|m| m.kind == REPORT), "{m:?}");
    assert!(lsp(m.iter().find(|m| change_id(m) == 7).unwrap()).delegated);
    s.tell("P", update(8, 2, true, &[20]));
    assert_eq!(s.best(), labels(&[20]));
    s.take("P");

    let mut wrong = |m: Message, e: (u8, u8)| {
        s.tell("P", m);
        let got = s.take("P");
        assert_eq!(got.iter().map(error).collect::<Vec<_>>(), [Some(e)]);
        assert_eq!(s.best(), labels(&[20]));
        got[0].clone()
    };
    let m = wrong(update(9, 77, true, &[21]), (19, 3));
    assert_eq!(change_id(&m), 9);
    wrong(update(9, 1, true, &[21]), (19, 1));
    wrong(update(9, 2, true, &[21; 9]), (10, 3));
    let l = Body::Lsp(Lsp { id: 2, delegated: true, ..Lsp::default() });
    let c = Body::Change { id: 9, remove: false };
    wrong(Message::new(UPDATE, [c.clone().into(), l.clone().into()]), (6, 9));
    wrong(Message::new(UPDATE, [c.clone().into()]), (6, 8));
    wrong(Message::new(UPDATE, [l.clone().into()]), (6, 10));
    let hop = Hop { label: None, nai: Nai::Node(ip("1.2.3.4")), ..Hop::label(0) };
    wrong(Message::new(UPDATE, [c.into(), l.into(), Body::Route(vec![hop]).into()]), (10, 15));

    // Two in one message.
    let mut m = update(10, 2, true, &[22]);
    m.objects.extend(update(11, 77, true, &[22]).objects);
    s.tell("P", m);
    assert_eq!(s.best(), labels(&[22]));
    assert_eq!(s.take("P").iter().filter_map(error).collect::<Vec<_>>(), [(19, 3)]);

    // The server does not care any more.
    s.tell("P", update(12, 2, false, &[]));
    assert_eq!(s.best(), labels(&[22]));
    let m = s.take("P");
    assert!(m.len() == 2 && m.iter().all(|m| !lsp(m).delegated && change_id(m) == 12), "{m:?}");
    s.tell("P", update(13, 2, true, &[23]));
    assert_eq!(error(&s.take("P")[0]), Some((19, 1)));
}

#[test]
fn changes_of_the_configuration() {
    let mut s = Sim::computed();
    s.configure("segment-list A\nno index 2");
    let m = s.take("P");
    assert_eq!((m.len(), lsp(&m[0]).id, route(&m[0])), (1, 1, hops(&[16010])));
    // Other constraints are reported, so that the server can act.
    s.configure("policy color 1 endpoint 1.1.1.1\ncandidate-path preference 200 name dyn dynamic\nbandwidth 7");
    let m = s.take("P");
    assert!(m.len() == 1 && m[0].objects.contains(&Body::Bandwidth(7.0).into()), "{m:?}");
    s.configure("policy color 1 endpoint 1.1.1.1\nno candidate-path preference 200");
    let m = s.take("P");
    let gone = m.iter().find(|m| lsp(m).removed).unwrap();
    assert_eq!((lsp(gone).id, lsp(gone).status), (2, Status::Down as u8));
    assert!(gone.objects.contains(&Body::Change { id: 0, remove: true }.required(true)));
    // The number is not used again.
    s.configure("policy color 1 endpoint 1.1.1.1\ncandidate-path preference 200 name dyn dynamic");
    let m = s.take("P");
    assert_eq!(m[0].kind, REQUEST);
    s.tell("P", reply(request_id(&m[0]), &[30]));
    assert!(s.take("P").iter().any(|m| lsp(m).id == 3));

    // A request for something that is gone.
    s.configure("policy color 2 endpoint 1.1.1.1\ncandidate-path preference 200 name dyn dynamic");
    let id = request_id(&s.take("P")[0]);
    s.configure("no policy color 2 endpoint 1.1.1.1");
    let m = s.take("P");
    assert_eq!((m[0].kind, request_id(&m[0])), (NOTIFICATION, id));
    assert!(m[0].objects.contains(&Body::Notification(1, 1).into()));
}

#[test]
fn no_answer() {
    let mut s = Sim::new(CONF, &["P"]);
    s.up("P", STATEFUL);
    s.wait(29);
    assert_eq!(s.take("P"), []);
    s.wait(100);
    let m = s.take("P");
    assert_eq!(m.iter().filter(|m| m.kind == REQUEST).map(request_id).collect::<Vec<_>>(), [2, 3, 4]);
    assert_eq!(m.iter().filter(|m| m.kind == NOTIFICATION).map(request_id).collect::<Vec<_>>(), [1, 2, 3, 4]);
    // Then the server gets it without a path.
    let last = m.last().unwrap();
    assert!(last.kind == REPORT && lsp(last).delegated && route(last).is_empty());
    s.wait(1000);
    assert_eq!(s.take("P"), []);
    s.tell("P", update(1, 2, true, &[17]));
    assert_eq!(s.best(), labels(&[17]));
    s.take("P");
    // Too late.
    s.tell("P", reply(4, &[18]));
    assert_eq!(s.take("P").iter().map(error).collect::<Vec<_>>(), [Some((7, 0))]);
}

#[test]
fn no_path() {
    for stateful in [STATEFUL, None] {
        let mut s = Sim::new(CONF, &["P"]);
        let m = s.up("P", stateful);
        assert_eq!(m.iter().any(|m| m.kind == REPORT), stateful.is_some());
        s.tell("P", Message::new(REPLY, [Body::Request { id: 1 }.into(), Body::NoPath.into()]));
        let m = s.take("P");
        assert_eq!(m.len(), stateful.is_some() as usize, "{m:?}");
        s.wait(61);
        let m = s.take("P");
        assert_eq!(m.len(), stateful.is_none() as usize, "asks again: {m:?}");
        // Other constraints are another question.
        s.tell("P", Message::new(REPLY, [Body::Request { id: 2 }.into(), Body::NoPath.into()]));
        s.take("P");
        s.configure("policy color 1 endpoint 1.1.1.1\ncandidate-path preference 200 name dyn dynamic\nno bandwidth");
        assert!(s.take("P").iter().any(|m| m.kind == REQUEST));
    }
}

#[test]
fn a_stateless_server() {
    let mut s = Sim::new(CONF, &["P"]);
    assert_eq!(s.up("P", None).iter().map(|m| m.kind).collect::<Vec<_>>(), [REQUEST]);
    s.tell("P", reply(1, &[17]));
    assert_eq!(s.best(), labels(&[17]));
    assert_eq!(s.take("P"), []);
    // It has to be asked again. Until then the old path is used.
    s.configure("policy color 1 endpoint 1.1.1.1\ncandidate-path preference 200 name dyn dynamic\nno bandwidth");
    assert_eq!(s.best(), labels(&[17]));
    let m = s.take("P");
    assert_eq!((m.len(), m[0].kind), (1, REQUEST));
    s.tell("P", reply(2, &[18]));
    assert_eq!(s.best(), labels(&[18]));
    s.wait(300);
    assert_eq!(s.take("P"), []);
}

#[test]
fn a_bad_route_in_a_reply() {
    let mut s = Sim::new(CONF, &["P"]);
    s.up("P", STATEFUL);
    s.tell("P", reply(1, &[17; 9]));
    let m = s.take("P");
    assert_eq!(error(&m[0]), Some((10, 3)));
    assert!(m[1].kind == REPORT && route(&m[1]).is_empty() && lsp(&m[1]).delegated);
    assert_eq!(s.best(), labels(&[16010, 16020]));
}

#[test]
fn servers_create_paths() {
    let mut s = Sim::computed();
    s.tell("P", create(5, "made", Some(7), &[40, 41]));
    let k = PolicyKey { endpoint: ip("9.9.9.9"), color: 7 };
    assert_eq!(s.policies.list[&k].best, Some(255));
    assert_eq!(s.policies.list[&k].binding_sid, Some(2222));
    let m = s.take("P");
    assert_eq!(m.iter().map(change_id).collect::<Vec<_>>(), [5, 5]);
    let l = lsp(&m[1]);
    assert!(l.created && l.delegated && l.id == 3 && l.name.as_deref() == Some("made"));
    // Changed by an update, and by creating it again.
    s.tell("P", update(6, 3, true, &[42]));
    assert_eq!(s.policies.list[&k].candidates[&255].hops, hops(&[42]));
    s.tell("P", create(7, "made", Some(7), &[43]));
    assert_eq!(s.policies.list[&k].candidates[&255].hops, hops(&[43]));
    s.take("P");

    let mut wrong = |m: Message, e: (u8, u8)| {
        s.tell("P", m);
        assert_eq!(s.take("P").iter().map(error).collect::<Vec<_>>(), [Some(e)]);
    };
    wrong(create(8, "made", Some(8), &[43]), (23, 1));
    wrong(create(8, "other", Some(8), &[]), (6, 9));
    wrong(create(8, "other", Some(8), &[43; 9]), (10, 3));
    let without = |f: fn(&Body) -> bool| {
        let mut m = create(8, "other", Some(8), &[43]);
        m.objects.retain(|o| !f(&o.body));
        m
    };
    wrong(without(|b| matches!(b, Body::Ends(..))), (6, 3));
    wrong(without(|b| matches!(b, Body::Lsp(_))), (6, 8));
    let mut m = without(|b| matches!(b, Body::Lsp(_)));
    m.objects.push(Body::Lsp(Lsp::default()).into());
    wrong(m, (10, 8));
    let mut m = without(|b| matches!(b, Body::Lsp(_)));
    m.objects.push(Body::Lsp(Lsp { id: 3, name: Some("x".into()), ..Lsp::default() }).into());
    wrong(m, (19, 8));
    wrong(remove(8, 99), (19, 3));
    wrong(remove(8, 2), (19, 9));

    s.tell("P", remove(9, 3));
    assert!(!s.policies.list.contains_key(&k));
    let m = s.take("P");
    assert!(m.len() == 1 && lsp(&m[0]).removed && change_id(&m[0]) == 9);
    // Without a color.
    s.tell("P", create(10, "made", None, &[43]));
    assert!(s.policies.list.contains_key(&PolicyKey { color: 1, ..k }));
}

#[test]
fn creating_has_to_be_allowed() {
    let mut s = Sim::computed();
    s.configure("pcep\npce P\nno pce-initiated");
    let m = s.take("P").pop().unwrap();
    let Body::Open { can, .. } = &m.objects[0].body else { panic!() };
    assert_eq!(can.stateful, Some(CAN_UPDATE));
    s.up_again("P");
    s.tell("P", create(5, "made", Some(7), &[40]));
    assert_eq!(s.take("P").iter().map(error).collect::<Vec<_>>(), [Some((24, 1))]);
}

impl Sim {
    fn up_again(&mut self, name: &str) {
        self.tell(name, open(30, 120, STATEFUL));
        self.tell(name, alive());
        self.take(name);
    }
    /// P is responsible, Q is up as well.
    fn two() -> Sim {
        let mut s = Sim::computed();
        s.configure("pcep\npcc\npeer Q precedence 20");
        let m = s.up("Q", STATEFUL);
        // It is told the paths, too, but is not responsible.
        assert_eq!(m.iter().map(|m| m.kind).collect::<Vec<_>>(), [REPORT; 3]);
        assert!(m.iter().all(|m| !lsp(m).delegated));
        assert_eq!(s.engine.best.as_deref(), Some("P"));
        s
    }
}

#[test]
fn another_server_takes_over() {
    let mut s = Sim::two();
    s.tell("Q", update(1, 2, true, &[50]));
    assert_eq!(error(&s.take("Q")[0]), Some((19, 1)));
    s.tell("P", create(5, "made", Some(7), &[40]));
    s.take("Q");
    let made = PolicyKey { endpoint: ip("9.9.9.9"), color: 7 };

    s.got.remove("P");
    s.engine.closed("P", s.now);
    s.settle();
    s.wait(9);
    assert_eq!(s.take("Q"), []);
    s.wait(2);
    let m = s.take("Q");
    assert_eq!(m.iter().filter(|m| lsp(m).delegated).count(), 2, "{m:?}");
    // Nothing is lost.
    s.wait(500);
    assert_eq!(s.best(), labels(&[17, 18]));
    assert!(s.policies.list.contains_key(&made));
    s.tell("Q", update(2, 2, true, &[51]));
    assert_eq!(s.best(), labels(&[51]));
    s.take("Q");

    // The better one comes back.
    s.got.insert("P", vec![]);
    while s.state("P") == State::Idle {
        s.wait(1);
    }
    assert!(s.engine.peers["P"].failed_before);
    s.up_again("P");
    assert_eq!(s.engine.best.as_deref(), Some("P"));
    assert!(!s.engine.peers["P"].failed_before);
    assert!(s.take("Q").iter().all(|m| !lsp(m).delegated));
    s.tell("P", update(3, 2, true, &[52]));
    assert_eq!(s.best(), labels(&[52]));

    // A change of the precedence is enough.
    s.take("P");
    s.take("Q");
    s.configure("pcep\npcc\npeer Q precedence 5");
    assert_eq!(s.engine.best.as_deref(), Some("Q"));
    assert!(s.take("Q").iter().any(|m| lsp(m).id == 2 && lsp(m).delegated));
    assert!(s.take("P").iter().any(|m| lsp(m).id == 2 && !lsp(m).delegated));
    // But P stays responsible for what it has made.
    s.tell("P", remove(4, 3));
    assert!(!s.policies.list.contains_key(&made));
    // The same precedence: the higher address.
    s.configure("pcep\npcc\npeer Q precedence 10");
    assert_eq!(s.engine.best.as_deref(), Some("Q"));
}

#[test]
fn a_short_interruption() {
    let mut s = Sim::two();
    s.take("Q");
    s.engine.closed("P", s.now);
    s.settle();
    s.wait(2);
    let m = s.up("P", STATEFUL);
    assert!(m.iter().any(|m| m.kind == REPORT && lsp(m).id == 2 && lsp(m).sync && lsp(m).delegated));
    assert!(m.iter().all(|m| m.kind == REPORT));
    s.wait(100);
    assert_eq!(s.take("Q"), []);
    assert_eq!(s.best(), labels(&[17, 18]));
}

#[test]
fn nobody_is_left() {
    let mut s = Sim::computed();
    s.tell("P", create(5, "made", Some(7), &[40]));
    s.got.remove("P");
    s.engine.closed("P", s.now);
    s.settle();
    s.wait(29);
    assert_eq!((s.best(), s.policies.list.len()), (labels(&[17, 18]), 2));
    s.wait(2);
    assert_eq!((s.best(), s.policies.list.len()), (labels(&[16010, 16020]), 1));
    // Removing the server does the same at once.
    let mut s = Sim::computed();
    s.configure("pcep\npcc\nno peer P");
    assert_eq!(s.best(), labels(&[16010, 16020]));
    let m = s.take("P");
    assert_eq!(m.last().unwrap().objects, [Body::Close(1).into()]);
    assert!(s.engine.peers.is_empty() && s.engine.deadline().is_none(), "{:?}", s.engine.deadline());
}

#[test]
fn silence() {
    let mut s = Sim::computed();
    s.wait_silent(119, &["P"]);
    assert_eq!(s.state("P"), State::Up);
    s.wait_silent(2, &["P"]);
    assert_ne!(s.state("P"), State::Up);
    assert!(s.take("P").iter().any(|m| m.objects == [Body::Close(2).into()]));
}

#[test]
fn keepalives_are_sent_in_time() {
    let mut s = Sim::computed();
    s.got.get_mut("P").unwrap().clear();
    s.wait(300);
    assert_eq!(s.got["P"].len(), 10);
    // Without a dead timer nothing is expected.
    let mut s = Sim::new(&CONF.replace("pce-initiated", "timer min-peer-keep-alive 1"), &["P"]);
    s.tell("P", open(255, 0, STATEFUL));
    assert_eq!(error(&s.take("P")[1]), Some((1, 4)), "a dead timer of zero is below the minimum");
}

#[test]
fn settings_are_negotiated() {
    let mut s = Sim::new(&CONF.replace("pce-initiated", "timer max-peer-keep-alive 20 min-peer-dead-timer 60"), &["P"]);
    s.take("P");
    s.tell("P", open(30, 40, STATEFUL));
    let m = s.take("P");
    assert_eq!(error(&m[0]), Some((1, 4)));
    assert!(matches!(m[0].objects[1].body, Body::Open { keepalive: 20, dead: 60, .. }));
    // The server wants something else, too.
    let wish = open(5, 20, None).objects.remove(0);
    s.tell("P", Message::new(ERROR, [Body::Error(1, 4).into(), wish.clone()]));
    let m = s.take("P");
    assert!(matches!(m[0].objects[0].body, Body::Open { keepalive: 5, dead: 20, .. }));
    s.tell("P", alive());
    s.tell("P", open(20, 60, STATEFUL));
    assert_eq!(s.state("P"), State::Up);
    assert_eq!((s.engine.peers["P"].keepalive, s.engine.peers["P"].dead), (20, 60));
    s.got.get_mut("P").unwrap().clear();
    s.wait(100);
    assert_eq!(s.got["P"].iter().filter(|m| m.kind == KEEPALIVE).count(), 20);

    // But not for ever.
    let mut s = Sim::new(&CONF.replace("pce-initiated", "timer max-peer-keep-alive 20"), &["P"]);
    s.tell("P", open(30, 40, STATEFUL));
    s.tell("P", open(31, 40, STATEFUL));
    assert_eq!(s.take("P").iter().filter_map(error).collect::<Vec<_>>(), [(1, 4), (1, 5)]);
    assert_eq!(s.state("P"), State::Idle);
    let mut s = Sim::new(CONF, &["P"]);
    s.tell("P", Message::new(ERROR, [Body::Error(1, 4).into(), wish.clone()]));
    assert_eq!(s.state("P"), State::Opening { ours: false, theirs: false });
    s.tell("P", Message::new(ERROR, [Body::Error(1, 4).into(), wish]));
    assert_eq!(s.state("P"), State::Idle);
    let mut s = Sim::new(CONF, &["P"]);
    s.tell("P", Message::new(ERROR, [Body::Error(1, 3).into()]));
    assert_eq!(s.state("P"), State::Idle);
}

#[test]
fn opening_takes_too_long() {
    for (told, e) in [(None, (1, 2)), (Some(open(30, 120, None)), (1, 7))] {
        let mut s = Sim::new(CONF, &["P"]);
        told.into_iter().for_each(|m| s.tell("P", m));
        s.wait_silent(61, &["P"]);
        assert_eq!(s.take("P").iter().filter_map(error).collect::<Vec<_>>(), [e]);
    }
    let mut s = Sim::new(CONF, &["P"]);
    s.tell("P", update(1, 1, true, &[17]));
    assert_eq!(s.take("P").iter().filter_map(error).collect::<Vec<_>>(), [(1, 1)]);
    assert_eq!(s.state("P"), State::Idle);
}

#[test]
fn attempts_become_rarer() {
    let mut s = Sim::new(CONF, &[]);
    let mut times = vec![];
    let start = s.now;
    while s.now < start + Duration::from_secs(1000) {
        s.now = s.engine.deadline().unwrap();
        times.push((s.now - start).as_secs());
        s.engine.tick(s.now);
        s.settle();
    }
    assert!((12..=20).contains(&times.len()), "{times:?}");
    assert!(times.windows(2).all(|t| t[1] - t[0] <= 120), "{times:?}");
}

#[test]
fn nonsense() {
    let mut s = Sim::computed();
    for _ in 0..5 {
        s.tell("P", Message::new(99, []));
        assert_eq!(s.take("P").iter().map(error).collect::<Vec<_>>(), [Some((2, 0))]);
    }
    s.tell("P", Message::new(99, []));
    assert_eq!(s.take("P").iter().find(|m| m.kind == CLOSE).unwrap().objects, [Body::Close(5).into()]);
    assert_eq!(s.engine.peers["P"].counters[1][0], 6);

    let mut s = Sim::computed();
    // Slowly enough is all right.
    for _ in 0..20 {
        s.tell("P", reply(1000, &[17]));
        s.wait(15);
    }
    assert_eq!(s.state("P"), State::Up);
    for _ in 0..3 {
        s.tell("P", reply(1000, &[17]));
    }
    assert_ne!(s.state("P"), State::Up);

    let mut s = Sim::computed();
    s.engine.received("P", &[0x20, 11, 0, 3], s.now);
    s.settle();
    assert_eq!(s.take("P")[0].objects, [Body::Close(3).into()]);

    // A second session on the same connection, and news that need no answer.
    let mut s = Sim::computed();
    s.tell("P", open(30, 120, STATEFUL));
    assert_eq!(s.take("P").iter().map(error).collect::<Vec<_>>(), [Some((9, 0))]);
    s.tell("P", Message::new(NOTIFICATION, [Body::Notification(2, 1).into()]));
    s.tell("P", Message::new(ERROR, [Body::Error(19, 1).into()]));
    assert_eq!((s.take("P"), s.state("P")), (vec![], State::Up));
    s.tell("P", Message::new(CLOSE, [Body::Close(1).into()]));
    assert_ne!(s.state("P"), State::Up);
    assert_eq!(s.take("P"), []);
}

#[test]
fn messages_in_pieces() {
    let mut s = Sim::computed();
    let mut data = update(5, 2, true, &[60]).encode();
    data.extend(update(6, 2, true, &[61]).encode());
    for b in data {
        s.engine.received("P", &[b], s.now);
        s.settle();
    }
    assert_eq!(s.best(), labels(&[61]));
}

#[test]
fn ends_of_another_family() {
    let mut s = Sim::new(CONF, &["P"]);
    s.up("P", STATEFUL);
    s.configure("policy color 1 endpoint 2001:db8::1\ncandidate-path preference 100 name six explicit segment-list A");
    assert_eq!(s.take("P"), [], "there is no address for our end");
    s.engine.router(Some(ip("10.0.0.9")), Some(ip("2001:db8::9")), s.now);
    s.settle();
    let m = s.take("P");
    assert_eq!((m.len(), lsp(&m[0]).ends), (1, Some((ip("2001:db8::9"), ip("2001:db8::1")))));
}

#[test]
fn clearing_a_session() {
    let mut s = Sim::computed();
    s.engine.reset("P", s.now);
    s.settle();
    let m = s.take("P");
    assert_eq!(m.iter().map(|m| m.kind).collect::<Vec<_>>(), [CLOSE, OPEN]);
    s.tell("P", open(30, 120, STATEFUL));
    s.tell("P", alive());
    assert_eq!(s.best(), labels(&[17, 18]));
    s.engine.stop(s.now);
    s.settle();
    assert!(s.take("P").iter().any(|m| m.kind == CLOSE));
}

#[test]
fn processes_come_and_go() {
    HANDOVERS.set(Some(0));
    a_session_with_a_path();
    updates();
    changes_of_the_configuration();
    no_answer();
    no_path();
    a_stateless_server();
    a_bad_route_in_a_reply();
    servers_create_paths();
    creating_has_to_be_allowed();
    another_server_takes_over();
    a_short_interruption();
    nobody_is_left();
    silence();
    keepalives_are_sent_in_time();
    settings_are_negotiated();
    opening_takes_too_long();
    attempts_become_rarer();
    nonsense();
    messages_in_pieces();
    ends_of_another_family();
    clearing_a_session();
}

/// A server that does not wait for long hears something just before.
#[test]
fn before_a_pause() {
    let pause = Duration::from_secs(3);
    for (timers, secs, n) in [("", 29, 0), ("timer keep-alive 3 dead-timer 4", 2, 1), ("timer keep-alive 3 dead-timer 4", 0, 0), ("timer keep-alive 30 dead-timer 20", 15, 0), ("timer keep-alive 30 dead-timer 20", 18, 1)] {
        let mut s = Sim::new(&CONF.replace("pce-initiated", timers), &["P"]);
        s.up("P", STATEFUL);
        s.got.get_mut("P").unwrap().clear();
        s.wait(secs);
        s.engine.will_pause(pause, s.now);
        s.settle();
        assert_eq!(s.got["P"].len(), n, "{timers} {secs}");
    }
}

#[test]
fn records_of_the_first_version() {
    // A server that has made a path and was asked for another one, and one that is away.
    let mut s = Sim::new(&CONF.replace("exit\npce Q", "tcp-md5-auth hidden\nexit\npce Q"), &["P"]);
    s.up("P", STATEFUL);
    s.tell("P", create(5, "made", Some(7), &[40]));
    s.tell("P", Message::new(99, []));
    s.configure("policy color 3 endpoint 1.1.1.1\nbinding-sid 1112\ncandidate-path preference 100 name x dynamic\nbandwidth 7\nexit\npcep\npcc\npeer Q precedence 20");
    s.tell("P", reply(1, &[17, 18]));
    s.policies.reserved(1111, true);
    s.apply();
    s.settle();
    let mut t = Topology::default();
    t.nodes.insert(NodeId::Isis { system: [1; 6], circuit: 0 }, Node { local: true, ..Node::default() });
    let view = View(BTreeMap::from([(Origin { protocol: ted_api::Protocol::Isis, instance: "I".into(), vrf: rib_api::VrfId::DEFAULT, area: 2 }, t)]));
    let now = s.records(&view);
    assert!(!format!("{now:?}").contains("hidden"));
    let fd = UdpSocket::bind("127.0.0.1:0").unwrap();
    golden("src/handover.json", &now, fd.as_fd(), |i| {
        let (mut e, mut p, mut c) = (Engine::new(Rng::new(1)), Policies::default(), BTreeMap::new());
        let view = handover::read(i, &s.conf, s.servers(), &mut e, &mut p, &mut c).unwrap();
        records(|to| handover::write(to, &e, &p, &c, &view))
    });
}
