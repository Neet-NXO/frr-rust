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
