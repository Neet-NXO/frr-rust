//! A new process takes the place of this one: see [`module_api::handover`].
//!
//! Some neighbors give up after 30 ms, which can be less than what this takes. So the old
//! process goes on sending until the new one does, without any change of a state. What
//! arrives meanwhile waits in the sockets for the new one, except for what others want back.
//! That one begins with a packet to everybody and then reads what has arrived; nobody is
//! taken for dead for a full detection time.
//!
//! Clients are not handed over. They come back within moments, are recognized by their names
//! and keys, and until then their sessions stay as if they were there.

use super::*;
use module_api::handover::time;
use serde::{Deserialize, Serialize};
use std::os::fd::{AsFd, OwnedFd};

// The fields of these, and of `Session`, are what the next version reads and what this one
// reads of the last. More can be added with `#[serde(default)]`.

/// Record "bfd", always the first.
#[derive(Serialize, Deserialize)]
struct Head {
    #[serde(with = "time")]
    start: Instant,
}

/// Record "client", for each that has asked for something.
#[derive(Serialize, Deserialize)]
struct ClientRecord {
    name: String,
    /// What it asked for, and what it was told last.
    sessions: Vec<(SessionKey, SessionParams, SessionState)>,
}

/// Records "listener" and "raw6", with a socket.
#[derive(Serialize, Deserialize)]
struct Listener {
    vrf: VrfId,
    port: u16,
    v6: bool,
    device: u32,
}

/// Record "session", with the sockets that it has.
#[derive(Serialize, Deserialize)]
struct SessionRecord<S> {
    session: S,
    key: SessionKey,
    /// The line of the configuration.
    peer: Option<String>,
    /// Clients, by their order, and the key each of them used.
    clients: Vec<(usize, SessionKey)>,
    source: Option<IpAddr>,
    bound: bool,
    told: SessionState,
    was_up: Option<BTreeSet<String>>,
    socket: Option<UdpSocket>,
    echo: Option<EchoSocket>,
}

#[derive(Serialize, Deserialize)]
struct UdpSocket {
    port: u16,
    device: u32,
}

#[derive(Serialize, Deserialize)]
struct EchoSocket {
    ifindex: u32,
    mac: Vec<u8>,
    local: IpAddr,
    neighbor: Option<Mac>,
}

const PORTS: [Port; 4] = [Port::Single, Port::Multi, Port::Echo, Port::Sbfd];

impl Manager {
    /// From here on there may be another process with the same sockets.
    pub(super) fn share(&mut self, now: Instant) {
        self.phase = Phase::Held;
        for (id, e) in &mut self.sessions {
            e.s.share(now);
            match e.s.send_at(now).filter(|_| e.bound) {
                Some(t) => self.timers.set(*id, t),
                None => self.timers.cancel(id),
            }
        }
    }

    /// From here on there is only this one.
    pub(super) fn go_on(&mut self, now: Instant) {
        self.phase = Phase::Works;
        self.rest = None;
        // First those whose neighbors give up first.
        let mut ids: Vec<(u32, u32)> = self.sessions.values().map(|e| (e.s.interval(), e.s.discr)).collect();
        ids.sort_unstable();
        for (_, id) in ids {
            let e = self.sessions.get_mut(&id).unwrap();
            e.s.go_on(now);
            if e.bound {
                self.with(id, now, |s, keys, out| s.send(now, keys, out));
            } else {
                self.post(id, now);
            }
        }
    }

    pub(super) fn write(&self, to: &mut ToNext) -> Result<(), String> {
        if !self.before.is_empty() || !self.waiting.is_empty() || self.sessions.values().any(|e| e.resume.is_some()) {
            return Err("BFD has been restarted just now, and not all its sessions are back; try again in some seconds".into());
        }
        self.records(to).map_err(|e| e.to_string())
    }

    fn records(&self, to: &mut ToNext) -> io::Result<()> {
        to.put("bfd", &Head { start: self.start })?;
        let mut numbers = HashMap::new();
        for (id, u) in self.users.iter().filter(|u| !u.1.sessions.is_empty()) {
            numbers.insert(*id, numbers.len());
            let sessions = u.sessions.iter().map(|(k, a)| (*k, a.params.clone(), a.told)).collect();
            to.put("client", &ClientRecord { name: u.name.clone(), sessions })?;
        }
        for (&(vrf, port, v6), (s, _)) in &self.shared {
            to.put_with("listener", &Listener { vrf, port: port as u16, v6, device: s.device_index() }, &[s.as_fd()])?;
        }
        if let Some(s) = &self.raw6 {
            to.put_with("raw6", &(), &[s.as_fd()])?;
        }
        // Those with the same peer in their order, which counts if a key fits several.
        let mut peers: Vec<_> = self.by_peer.iter().collect();
        peers.sort_unstable();
        for e in peers.into_iter().flat_map(|p| p.1).map(|id| &self.sessions[id]) {
            let r = SessionRecord {
                session: &e.s,
                key: e.key,
                peer: e.conf.as_ref().map(PeerKey::to_string),
                clients: e.users.iter().filter_map(|(u, k)| Some((*numbers.get(u)?, *k))).collect(),
                source: e.source,
                bound: e.bound,
                told: e.told,
                was_up: e.was_up.clone(),
                socket: e.sock.as_ref().map(|(s, _, port)| UdpSocket { port: *port, device: s.device_index() }),
                echo: e.echo.as_ref().map(|x| EchoSocket { ifindex: x.ifindex, mac: x.ours.clone(), local: x.local, neighbor: x.neighbor }),
            };
            let socks: Vec<_> = e.sock.iter().map(|s| s.0.as_fd()).chain(e.echo.iter().map(|x| x.sock.as_fd())).collect();
            to.put_with("session", &r, &socks)?;
        }
        Ok(())
    }

    /// Takes everything as it is. What it means for this version, configuration and state of the
    /// interfaces is found out by [`Manager::reconcile`] once this process works.
    pub(super) fn read(&mut self, from: &mut In) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        while let Some(mut r) = from.next().map_err(e)? {
            match r.kind() {
                "bfd" => self.start = r.get::<Head>().map_err(e)?.start,
                "client" => {
                    let c: ClientRecord = r.get().map_err(e)?;
                    let sessions = c.sessions.into_iter().map(|(k, params, told)| (k, Asked { params, told })).collect();
                    self.users.insert(BEFORE + self.users.len() as u64, User { name: c.name, sink: None, sessions });
                }
                "listener" => {
                    let l: Listener = r.get().map_err(e)?;
                    let port = PORTS.into_iter().find(|p| *p as u16 == l.port).ok_or("a socket for an unknown purpose")?;
                    let t = self.token(Token::Shared(l.vrf, port, l.v6));
                    self.shared.insert((l.vrf, port, l.v6), (Sock::from_fd(r.fd().map_err(e)?, l.v6, l.device), t));
                }
                "raw6" => self.raw6 = Some(Sock::from_fd(r.fd().map_err(e)?, true, 0)),
                "session" => {
                    let fds = std::mem::take(&mut r.fds);
                    self.read_session(r.get().map_err(e)?, fds)?;
                }
                _ => r.unknown().map_err(e)?,
            }
        }
        // They would all fail without their interfaces.
        if !self.sessions.is_empty() && self.ifaces.ifs.is_empty() {
            return Err("the RIB does not say which interfaces there are".into());
        }
        Ok(())
    }

    fn read_session(&mut self, r: SessionRecord<Session>, fds: Vec<OwnedFd>) -> Result<(), String> {
        let (id, v6) = (r.session.discr, r.key.peer.is_ipv6());
        let mut fds = fds.into_iter();
        let mut fd = || fds.next().ok_or("a session without its sockets");
        let conf = match &r.peer {
            None => None,
            Some(l) => {
                let k = PeerKey::parse(&l.split(' ').skip(1).collect::<Vec<_>>()).ok();
                // It would end the session.
                Some(k.filter(|k| self.conf.peers.contains_key(k)).ok_or_else(|| format!("'{l}' is not configured here"))?)
            }
        };
        let sock = match r.socket {
            Some(u) => Some((Sock::from_fd(fd()?, v6, u.device), self.token(Token::Session(id)), u.port)),
            None => None,
        };
        let echo = match r.echo {
            Some(x) => Some(EchoIo {
                sock: Sock::from_fd(fd()?, false, 0),
                token: self.token(Token::Echo(id)),
                ifindex: x.ifindex,
                ours: x.mac,
                local: x.local,
                neighbor: x.neighbor,
            }),
            None => None,
        };
        let users = r.clients.into_iter().map(|(n, k)| (BEFORE + n as u64, k)).collect();
        self.by_peer.entry(r.key.peer).or_default().push(id);
        let e = Entry {
            s: r.session,
            key: r.key,
            conf,
            users,
            profile: None,
            source: r.source,
            bound: r.bound,
            sock,
            echo,
            told: r.told,
            resume: None,
            was_up: r.was_up,
            saved: None,
        };
        match self.sessions.insert(id, e) {
            None => Ok(()),
            Some(_) => Err(format!("two sessions with the number {id}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use bfd_api::Diag;
    use module_api::handover::pair;
    use serde_json::Value;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::mpsc::{channel, Receiver, TryIter};
    use SessionState::{AdminDown, Down, Up};

    /// The records and how many sockets they have, without an order for those that have none.
    fn written(m: &Manager) -> Vec<(String, Value, usize)> {
        let (mut out, input) = pair(1).unwrap();
        m.records(&mut out).unwrap();
        out.finish().unwrap();
        let (mut all, mut input): (Vec<(_, Value, _)>, _) = (vec![], input().unwrap());
        while let Some(r) = input.next().unwrap() {
            all.push((r.kind().to_string(), r.get().unwrap(), r.fds.len()));
        }
        all[1..].sort_by_key(|r| (r.0.clone(), r.1["port"].as_u64()));
        all
    }

    fn adopt(new: &mut Manager, old: &mut Manager, now: Instant) -> Result<(), String> {
        let (mut out, input) = pair(1).unwrap();
        old.export(&mut out, now)?;
        out.finish().unwrap();
        new.phase = Phase::Waits;
        new.adopt(&mut input().unwrap(), now)
    }

    fn with_conf(conf: &str) -> Manager {
        let mut m = Manager::assemble(Arc::new(NoRib(None)), vec![]);
        for l in module_api::config::parse(conf) {
            m.configure(&l, Instant::now()).unwrap();
        }
        m.rib(lo(), Instant::now());
        m
    }

    fn successor(old: &Manager) -> Manager {
        let mut new = with_conf(&old.running_config());
        new.state_file = "/dev/null/none".into();
        new
    }

    /// Another process goes on with it, and first says the same.
    fn replaced(mut old: Manager, now: Instant) -> Manager {
        let mut new = successor(&old);
        adopt(&mut new, &mut old, now).unwrap();
        assert_eq!(written(&new), written(&old));
        // What the configuration has told it means nothing yet.
        new.apply(now);
        new.tick(now);
        assert_eq!(written(&new), written(&old));
        drop(old);
        new.go(now);
        new.tick(now);
        new
    }

    /// A client that connects again as those in other processes do.
    struct Client {
        id: u64,
        name: &'static str,
        asked: Vec<(SessionKey, SessionParams)>,
        rx: Receiver<BfdEvent>,
    }
    impl Client {
        fn new(m: &mut Manager, id: u64, name: &'static str) -> Client {
            let mut c = Client { id, name, asked: vec![], rx: channel().1 };
            c.connect(m);
            c
        }
        fn connect(&mut self, m: &mut Manager) {
            let (tx, rx) = channel();
            self.rx = rx;
            let now = Instant::now();
            m.input(Input::Connect(self.id, self.name.into(), Box::new(move |e| tx.send(e).unwrap_or(()))), now);
            for (k, p) in self.asked.clone() {
                m.input(Input::Register(self.id, k, p), now);
            }
        }
        fn ask(&mut self, m: &mut Manager, k: SessionKey, p: SessionParams) {
            self.asked.push((k, p.clone()));
            m.input(Input::Register(self.id, k, p), Instant::now());
        }
        fn told(&self) -> TryIter<'_, BfdEvent> {
            self.rx.try_iter()
        }
        /// Changes alone.
        fn news(&self) -> Vec<(SessionState, SessionState)> {
            self.told().map(|e| (e.previous, e.state)).filter(|e| e.0 != e.1).collect()
        }
    }

    /// The neighbor says something.
    fn hear(m: &mut Manager, id: u32, state: SessionState, now: Instant) {
        let key = m.sessions[&id].key;
        let p = Packet {
            diag: 0,
            state,
            flags: 0,
            mult: 3,
            my_discr: 99,
            your_discr: if state == Down { 0 } else { id },
            min_tx: 1_000_000,
            min_rx: 1_000_000,
            min_echo_rx: 0,
        };
        let from = SocketAddr::new(key.peer, 50_000);
        let meta = proto_rt::Meta { len: 24, src: from, dst: key.local, ifindex: 1, ttl: Some(255) };
        m.control(key.vrf, key.multihop, &meta, &p.write(), now);
    }

    fn up(m: &mut Manager, id: u32, now: Instant) {
        hear(m, id, Down, now);
        hear(m, id, SessionState::Init, now);
        assert_eq!(m.sessions[&id].s.state, Up);
    }

    fn key(peer: &str, multihop: bool) -> SessionKey {
        SessionKey { peer: peer.parse().unwrap(), local: Some("127.0.0.1".parse().unwrap()), ifindex: !multihop as u32, vrf: VrfId::DEFAULT, multihop }
    }

    fn configured() -> Manager {
        let mut m = with_conf("bfd\n peer 127.0.0.2 local-address 127.0.0.1 interface lo\n  detect-multiplier 5\n peer 127.0.0.9 bfd-mode sbfd-init bfd-name x local-address 127.0.0.1 remote-discr 77\n");
        m.tick(Instant::now());
        m
    }

    fn only(m: &Manager, peer: &str) -> u32 {
        let ids = &m.by_peer[&peer.parse::<IpAddr>().unwrap()];
        assert_eq!(ids.len(), 1);
        ids[0]
    }

    /// The same story with one process and with one for every step: clients hear the same, and
    /// nothing changes but what has changed.
    #[test]
    fn a_process_for_every_step() {
        let run = |many: bool| {
            let now = Instant::now();
            let mut m = configured();
            let (mut a, mut b) = (Client::new(&mut m, 1, "ospf"), Client::new(&mut m, 2, "bgp"));
            let (one, two) = (key("127.0.0.2", false), key("127.0.0.3", true));
            let mut log = vec![];
            let mut next = |mut m: Manager, a: &mut Client, b: &mut Client| {
                log.push((a.news(), b.news()));
                if many {
                    let ports = |m: &Manager| m.sessions.values().map(|e| (e.s.discr, e.sock.as_ref().map(|s| s.2), e.s.state, e.s.stats.downs)).collect::<Vec<_>>();
                    let before = ports(&m);
                    m = replaced(m, now);
                    // Before and after they are back.
                    assert_eq!(ports(&m), before);
                    a.connect(&mut m);
                    b.connect(&mut m);
                    assert_eq!(ports(&m), before);
                    assert_eq!((a.told().filter(|e| e.state != e.previous).count(), b.news().len()), (0, 0));
                    assert!(m.users.keys().all(|u| *u < BEFORE));
                }
                m
            };
            m = next(m, &mut a, &mut b);
            a.ask(&mut m, SessionKey { local: None, ..one }, SessionParams::default().profile("p"));
            m = next(m, &mut a, &mut b);
            let id = only(&m, "127.0.0.2");
            up(&mut m, id, now);
            m = next(m, &mut a, &mut b);
            b.ask(&mut m, one, SessionParams::default());
            b.ask(&mut m, two, SessionParams::default().intervals(4, 600, 700).min_ttl(10));
            m = next(m, &mut a, &mut b);
            a.ask(&mut m, two, SessionParams::default().intervals(5, 500, 600).min_ttl(20));
            let id = only(&m, "127.0.0.3");
            let e = &m.sessions[&id].s.p;
            assert_eq!((e.mult, e.min_tx, e.min_rx, e.min_ttl), (5, 600_000, 500_000, 10));
            let p = e.clone();
            m = next(m, &mut a, &mut b);
            assert_eq!(m.sessions[&id].s.p, p);
            up(&mut m, id, now);
            m = next(m, &mut a, &mut b);
            let one = only(&m, "127.0.0.2");
            hear(&mut m, one, AdminDown, now);
            m = next(m, &mut a, &mut b);
            m.sessions.get_mut(&id).unwrap().s.path_down(now);
            m.post(id, now);
            m = next(m, &mut a, &mut b);
            m.input(Input::Deregister(1, a.asked.pop().unwrap().0), now);
            m = next(m, &mut a, &mut b);
            assert_eq!(m.sessions[&id].s.p.mult, 4);
            m.conf.peers.clear();
            m.apply(now);
            m = next(m, &mut a, &mut b);
            m.input(Input::Disconnect(1), now);
            m.input(Input::Disconnect(2), now);
            (a.asked, b.asked) = (vec![], vec![]);
            m = next(m, &mut a, &mut b);
            assert_eq!((m.sessions.len(), m.shared.len()), (0, 0));
            log
        };
        let log = run(false);
        assert_eq!(log.iter().filter(|l| !l.0.is_empty()).count(), 4, "{log:?}");
        assert_eq!(run(true), log);
    }

    /// The new process cannot do it: the old one goes on as if nothing had been, however long
    /// that has taken.
    #[test]
    fn the_old_one_goes_on() {
        let now = Instant::now();
        let mut m = configured();
        let mut c = Client::new(&mut m, 1, "ospf");
        c.ask(&mut m, key("127.0.0.2", false), SessionParams::default());
        let id = only(&m, "127.0.0.2");
        up(&mut m, id, now);
        assert_eq!(c.news(), [(Down, Up)]);
        let mut no_peer = successor(&m);
        no_peer.conf = Config::default();
        let mut no_interfaces = successor(&m);
        no_interfaces.ifaces = Ifaces::default();
        let mut later = now;
        for (mut new, why) in [(no_peer, "is not configured here"), (no_interfaces, "does not say which interfaces")] {
            let e = adopt(&mut new, &mut m, later).unwrap_err();
            assert!(e.contains(why), "{e}");
            let sent = m.sessions[&id].s.stats.tx;
            // Longer than the detection time.
            for _ in 0..100 {
                later += Duration::from_millis(100);
                m.overlap(later);
                assert!(m.overlap_deadline().is_some_and(|t| t > later));
            }
            assert!((10..=15).contains(&(m.sessions[&id].s.stats.tx - sent)));
            m.resume(later);
            m.tick(later);
            let s = &m.sessions[&id].s;
            assert_eq!((s.state, s.stats.downs), (Up, 0));
            assert_eq!(c.told().count(), 0);
        }
        // It fails like any other after that.
        m.tick(later + m.sessions[&id].s.detection_time());
        assert_eq!(c.news(), [(Up, Down)]);
    }

    /// After a crash not everything is there at once.
    #[test]
    fn not_before_all_are_back() {
        let (conf, _) = peer();
        let now = Instant::now();
        let mut m = before(Some(&conf));
        let mut new = successor(&m);
        assert!(adopt(&mut new, &mut m, now).unwrap_err().contains("try again"));
        m.resume(now);
        m.conf.peers.insert(conf, Settings::default());
        m.rib(lo(), now);
        m.tick(now);
        assert_eq!(m.sessions[&7].s.state, Up);
        m = replaced(m, now);
        assert_eq!((m.sessions[&7].s.state, m.sessions[&7].s.stats.downs), (Up, 0));
    }

    /// A new process can die as soon as it has begun, and then the next one needs the file.
    #[test]
    fn saved_all_the_time() {
        let path = std::env::temp_dir().join(format!("bfd-saved-{}", std::process::id()));
        let now = Instant::now();
        let saved = || Store::open(&path, true).unwrap().1.into_iter().map(|r| (r.s.discr, r.port, r.conf)).collect::<Vec<_>>();
        let mut m = configured();
        m.state_file = path.clone();
        m.open_store(false);
        let id = only(&m, "127.0.0.2");
        up(&mut m, id, now);
        let what = [(id, m.sessions[&id].sock.as_ref().unwrap().2, m.sessions[&id].conf.as_ref().map(PeerKey::number))];
        assert_eq!(saved(), what);
        let mut new = successor(&m);
        new.state_file = path.clone();
        adopt(&mut new, &mut m, now).unwrap();
        new.tick(now);
        assert_eq!(saved(), what);
        new.go(now);
        assert_eq!(saved(), what);
        std::fs::remove_file(&path).unwrap();
    }

    /// Sessions wait for their clients, which hear of what they have missed.
    #[test]
    fn clients_come_back() {
        let now = Instant::now();
        let mut m = configured();
        let mut old: Vec<Client> = (1..).zip(["a", "b", "c", "d", "gone"]).map(|(i, n)| Client::new(&mut m, i, n)).collect();
        let (one, two) = (key("127.0.0.2", false), key("127.0.0.3", true));
        for c in &mut old {
            c.ask(&mut m, SessionKey { local: None, ..one }, SessionParams::default());
            c.ask(&mut m, two, SessionParams::default());
        }
        let ids = [only(&m, "127.0.0.2"), only(&m, "127.0.0.3")];
        ids.iter().for_each(|id| up(&mut m, *id, now));
        m = replaced(m, now);
        assert_eq!(m.sessions[&ids[1]].users.len(), 5);
        let back = |m: &mut Manager, name, first: SessionKey| {
            let mut c = Client::new(m, 10 + m.next_token, name);
            m.next_token += 1;
            c.ask(m, first, SessionParams::default());
            c.ask(m, two, SessionParams::default());
            c
        };
        // This one knows more of the same session than it did.
        let a = back(&mut m, "a", one);
        assert_eq!(a.told().map(|e| (e.previous, e.state, e.key)).collect::<Vec<_>>(), [(Up, Up, one), (Up, Up, two)]);
        m.sessions.get_mut(&ids[0]).unwrap().s.path_down(now);
        m.post(ids[0], now);
        assert_eq!(a.news(), [(Up, Down)]);
        let b = back(&mut m, "b", one);
        let e: Vec<BfdEvent> = b.told().collect();
        assert!(e[0].failed() && e[0].diag == Diag::PathDown && !e[1].failed(), "{e:?}");
        // Up again before it could ask.
        up(&mut m, ids[0], now);
        assert_eq!((a.news(), b.news()), (vec![(Down, Up)], vec![(Down, Up)]));
        assert_eq!(back(&mut m, "c", one).news(), []);
        // Nobody of that name before.
        assert_eq!(back(&mut m, "new", one).told().map(|e| (e.previous, e.state)).collect::<Vec<_>>(), [(Up, Up); 2]);
        // They could be replaced as well, together with BFD and once more.
        m = replaced(m, now);
        m = replaced(m, now);
        assert_eq!(back(&mut m, "d", one).news(), []);
        assert_eq!(m.sessions[&ids[1]].users.len(), 6);
        // The others do not come back.
        for id in ids {
            hear(&mut m, id, Up, now + CLIENTS_RETURN);
        }
        m.tick(now + CLIENTS_RETURN - Duration::from_millis(1));
        assert_eq!(m.users.len(), 6);
        m.tick(now + CLIENTS_RETURN + Duration::from_millis(1));
        assert_eq!((m.users.len(), m.clients_until), (1, None));
        assert_eq!(m.sessions[&ids[1]].users.len(), 1);
    }

    /// The process has died, and the session with it, or not.
    #[test]
    fn failed_after_a_crash() {
        let (_, one) = peer();
        for fails in [false, true] {
            let now = Instant::now();
            let mut m = before(None);
            m.rib(lo(), now);
            m.tick(now);
            let mut c = Client::new(&mut m, 1, "ospf");
            c.ask(&mut m, one, SessionParams::default());
            assert_eq!(c.told().map(|e| (e.previous, e.state)).collect::<Vec<_>>(), [(Up, Up)]);
            if fails {
                m.tick(now + Duration::from_secs(4));
                assert_eq!(c.news(), [(Up, Down)]);
            }
            // One that comes later has to hear of it, but only once.
            let expected: &[_] = if fails { &[(Up, Down)] } else { &[] };
            for (id, name, expected) in [(2, "bgp", expected), (3, "bgp", &[]), (4, "ospf", &[]), (5, "rip", expected)] {
                let mut c = Client::new(&mut m, id, name);
                c.ask(&mut m, one, SessionParams::default());
                assert_eq!(c.news(), expected, "{name} {id}");
            }
            m.tick(now + CLIENTS_RETURN * 2);
            let mut c = Client::new(&mut m, 6, "isis");
            c.ask(&mut m, one, SessionParams::default());
            assert_eq!(c.news(), []);
        }
    }

    /// The process of the RIB is another one. All stays until that has said what there is.
    #[test]
    fn another_rib() {
        let now = Instant::now();
        let mut m = configured();
        let calls = Rc::new(Cell::new(0));
        let c = calls.clone();
        m.reconnect = Box::new(move |_| c.set(c.get() + 1));
        let id = only(&m, "127.0.0.2");
        up(&mut m, id, now);
        let state = |m: &Manager| (m.sessions[&id].s.state, m.sessions[&id].bound);
        for (n, there) in [(1, true), (2, true), (3, false)] {
            m.rib(RibEvent::Closed, now);
            assert_eq!((calls.get(), state(&m)), (n, (Up, true)));
            m.input(Input::Rib(Arc::new(NoRib(None))), now);
            m.tick(now);
            assert_eq!(state(&m), (Up, true));
            let number = m.news.as_ref().unwrap().0;
            if n == 1 {
                // Again, before it could answer.
                continue;
            }
            if there {
                m.rib(lo(), now);
            }
            // That of another question.
            m.rib(RibEvent::Synced(number - 1), now);
            m.tick(now);
            assert_eq!(state(&m), (Up, true));
            m.rib(RibEvent::Synced(number), now);
            m.tick(now);
            assert_eq!(state(&m), if there { (Up, true) } else { (Down, false) });
        }
        assert_eq!(m.sessions[&id].s.diag, Diag::PathDown);
        m.rib(lo(), now);
        m.tick(now);
        assert_eq!(state(&m), (Down, true));
    }

    /// The same with the thread that connects, and which waits for the next one.
    #[test]
    fn connects_to_another_rib() {
        use module_api::{Instance, Services, Setup};
        use rib_api::{RibClosed, RibService};
        use std::sync::mpsc::Sender;
        /// Tells who has connected, and what number it wants to have back.
        struct Rib(Sender<(rib_api::EventSink, Receiver<u64>)>);
        impl RibService for Rib {
            fn connect(&self, _: Proto, sink: rib_api::EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
                let (tx, rx) = channel();
                self.0.send((sink, rx)).unwrap();
                Ok(Box::new(NoRib(Some(tx))))
            }
        }
        let (services, wait) = (Services::default(), Duration::from_secs(10));
        let dir = std::env::temp_dir().join(format!("bfd-rib-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = Context::new(Setup { module: "bfd", generation: 0, restarted: false, takes_over: false, state_dir: dir.clone(), services: services.clone(), on_failure: Box::new(|f| panic!("{}", f.reason)) });
        let (tx, connected) = channel();
        let provide = || services.provide::<dyn RibService>(Arc::new(Rib(tx.clone())));
        let mut rib = Some(provide());
        let i = Lazy::<Manager>::new(ctx.clone());
        let _bfd = Manager::on_start(&ctx, &i);
        let c = services.get::<dyn Bfd>().unwrap().connect("ospf", Box::new(|_| {})).unwrap();
        c.register(key("127.0.0.2", false), SessionParams::default()).unwrap();
        let shows = |name: &str| {
            let mut out = vec![];
            i.command("show bfd peers", &mut out).unwrap();
            let s = String::from_utf8(out).unwrap();
            assert!(s.contains(&format!("vrf default interface {name}\n")), "{s}");
        };
        let called = |name: &str| match lo() {
            RibEvent::Interface(i) => RibEvent::Interface(rib_api::InterfaceInfo { name: name.into(), ..i }),
            e => e,
        };
        let (mut sink, _) = connected.recv_timeout(wait).unwrap();
        sink(called("a"));
        shows("a");
        for (old, new) in [("a", "b"), ("b", "c")] {
            drop(rib.take());
            sink(RibEvent::Closed);
            assert!(connected.recv_timeout(Duration::from_millis(250)).is_err());
            shows(old);
            rib = Some(provide());
            let (next, number) = connected.recv_timeout(wait).unwrap();
            sink = next;
            let n = number.recv_timeout(wait).unwrap();
            sink(called(new));
            shows(old);
            sink(RibEvent::Synced(n));
            shows(new);
        }
        i.stop(Stop::Shutdown);
        drop(rib);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Also what is not there without rights, or only after a crash.
    #[test]
    fn everything_is_passed_on() {
        let mut m = configured();
        let mut c = Client::new(&mut m, 1, "ospf");
        c.ask(&mut m, key("127.0.0.2", false), SessionParams::default().profile("p"));
        c.ask(&mut m, key("127.0.0.3", true), SessionParams::default().intervals(4, 600, 700));
        let id = only(&m, "127.0.0.2");
        up(&mut m, id, Instant::now());
        let echo = EchoIo {
            sock: Sock::udp(false).unwrap(),
            token: m.token(Token::Echo(id)),
            ifindex: 1,
            ours: vec![2, 0, 0, 0, 0, 1],
            local: "127.0.0.1".parse().unwrap(),
            neighbor: Some([2, 0, 0, 0, 0, 2]),
        };
        let e = m.sessions.get_mut(&id).unwrap();
        (e.echo, e.was_up) = (Some(echo), Some(["ospf".into()].into()));
        m.raw6 = Some(Sock::udp(true).or_else(|_| Sock::udp(false)).unwrap());
        let all = written(&m);
        let kinds: Vec<(&str, usize)> = all.iter().map(|r| (&*r.0, r.2)).collect();
        let sockets = |k, n| ["listener"; 3].map(|_| (k, n));
        assert_eq!(kinds, [&[("bfd", 0), ("client", 0)], &sockets("listener", 1)[..], &[("raw6", 1), ("session", 2), ("session", 1), ("session", 1)]].concat());
        let t = &m.sessions[&id];
        let same = |e: &Entry| (e.echo.as_ref().map(|x| (x.ours.clone(), x.neighbor, x.local, x.ifindex)), e.was_up.clone(), e.told, e.source, e.conf.clone(), e.s.p.clone());
        let before = same(t);
        let mut new = successor(&m);
        adopt(&mut new, &mut m, Instant::now()).unwrap();
        assert_eq!((same(&new.sessions[&id]), written(&new)), (before, written(&m)));
    }

    /// The first version that did this has written the file. It has to be understood for ever.
    #[test]
    fn records_of_the_first_version() {
        let first: Vec<(String, Value, usize)> = serde_json::from_str(include_str!("handover.json")).unwrap();
        let mut m = successor(&configured());
        let (mut out, input) = pair(1).unwrap();
        let s = Sock::udp(false).unwrap();
        for (kind, v, n) in &first {
            out.put_with(kind, v, &vec![s.as_fd(); *n]).unwrap();
        }
        out.finish().unwrap();
        m.adopt(&mut input().unwrap(), Instant::now()).unwrap();
        // What it says is there, whatever has been added since.
        fn within(a: &Value, b: &Value) -> bool {
            match (a, b) {
                (Value::Object(a), Value::Object(b)) => a.iter().all(|(k, v)| b.get(k).is_some_and(|w| within(v, w))),
                (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(v, w)| within(v, w)),
                _ => a == b,
            }
        }
        let now = written(&m);
        assert_eq!(now.len(), first.len());
        for (a, b) in first.iter().zip(&now) {
            assert!((&a.0, a.2) == (&b.0, b.2) && within(&a.1, &b.1), "{a:#?}\n{b:#?}");
        }
    }
}
