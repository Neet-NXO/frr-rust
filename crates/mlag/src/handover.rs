//! A new process takes the place of this one: see [`module_api::handover`].
//!
//! It goes on with all connections and with every decision, so that the other router and the
//! hosts notice nothing. The setup is in the RIB and stays there. Until the new one goes on,
//! the old one still sends its signs of life. They count as messages, and may be the end of
//! what had to wait, so it says how much it has sent.
//!
//! What the RIB says to the new process meanwhile is kept, as the engine that it gets may
//! know more already ([`Known`]).

use crate::engine::{Engine, HostKey};
use crate::manager::{Backup, Conn, Manager};
use crate::wire::{lanes, Hello, Message};
use module_api::handover::{bytes, maybe_time, time, In, Out};
use proto_rt::Sock;
use rib_api::{Mac, MlagNews, MlagPorts, RibEvent};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Something, and when it was.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub struct At<T>(#[serde(with = "time")] pub Instant, pub T);

/// As the two routers say it to each other.
impl Serialize for Hello {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        bytes::serialize(&self.encode(None), s)
    }
}
impl<'a> Deserialize<'a> for Hello {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Hello, D::Error> {
        Hello::decode(&bytes::deserialize(d)?, None).map_err(|_| serde::de::Error::custom("not a hello"))
    }
}

/// Maps as lists of pairs.
pub mod pairs {
    use super::*;

    pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(m: &BTreeMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m)
    }
    pub fn deserialize<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>, D: Deserializer<'a>>(d: D) -> Result<BTreeMap<K, V>, D::Error> {
        Ok(Vec::deserialize(d)?.into_iter().collect())
    }
}
pub mod maybe_pairs {
    use super::*;

    pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(m: &Option<BTreeMap<K, V>>, s: S) -> Result<S::Ok, S::Error> {
        m.as_ref().map(|m| m.iter().collect::<Vec<_>>()).serialize(s)
    }
    pub fn deserialize<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>, D: Deserializer<'a>>(d: D) -> Result<Option<BTreeMap<K, V>>, D::Error> {
        Ok(Option::<Vec<_>>::deserialize(d)?.map(|v| v.into_iter().collect()))
    }
}

/// What a successor has heard from the RIB while it could not make use of it.
#[derive(Default)]
pub struct Known {
    /// The old process has got nothing since then.
    pub since: Option<Instant>,
    pub ports: Option<MlagPorts>,
    pub applied: Option<(u64, Option<String>)>,
    pub hosts: BTreeMap<HostKey, MlagNews>,
    pub neighbors: BTreeMap<(u16, IpAddr), At<MlagNews>>,
    pub asked: BTreeMap<(u16, IpAddr), At<MlagNews>>,
}

impl Known {
    pub fn hear(&mut self, e: RibEvent, now: Instant) {
        match e {
            RibEvent::MlagPorts(p) => self.ports = Some(p),
            RibEvent::MlagApplied { generation, error } => self.applied = Some((generation, error)),
            RibEvent::MlagNews(l) => for n in l {
                match n {
                    MlagNews::Host { vlan, mac, .. } => drop(self.hosts.insert((vlan, mac), n)),
                    MlagNews::Neighbor { vlan, ip, .. } => drop(self.neighbors.insert((vlan, ip), At(now, n))),
                    MlagNews::Ask { vlan, ip } => drop(self.asked.insert((vlan, ip), At(now, n))),
                }
            },
            _ => {}
        }
    }
}

// The names of the fields of these, and of those of the engine, are what the next version
// reads and what this one reads of the last. More can be added with `#[serde(default)]`.

/// Record "mlag", the first one.
#[derive(Serialize, Deserialize)]
struct Head {
    #[serde(with = "time")]
    since: Instant,
    /// To talk to the other router.
    ifindex: u32,
    found: Option<At<(IpAddr, Mac)>>,
    #[serde(with = "maybe_time")]
    patient_until: Option<Instant>,
    #[serde(with = "time")]
    beat_at: Instant,
    trouble: Option<String>,
}

/// Record "socket" on the interface to the other router: to listen, or to find it.
#[derive(Serialize, Deserialize)]
struct Socket {
    v6: bool,
    listens: bool,
    device: u32,
}

/// Record "backup", with the socket.
#[derive(Serialize, Deserialize)]
struct BackupRecord {
    device: u32,
    seq: u32,
    sent: Vec<At<u32>>,
    heard: (u64, u32),
}

/// Record "session", or "connection" for one that does not know yet who is there. With the
/// socket, and for a session with another one: see [`Progress`].
#[derive(Serialize, Deserialize)]
struct Connection {
    device: u32,
    peer: IpAddr,
    ours: bool,
    connected: bool,
    #[serde(with = "time")]
    since: Instant,
    hello: Hello,
    #[serde(with = "bytes")]
    input: Vec<u8>,
    #[serde(with = "bytes")]
    output: Vec<u8>,
    /// Messages in both directions.
    sent: u64,
    received: u64,
}

/// To send signs of life after everything has been written down.
pub struct Progress {
    /// Gets the length of all that has been sent, 4 bytes each time.
    to: UnixStream,
    next: Instant,
    /// Something has to wait. Then it is tried again.
    again: Option<Instant>,
}

/// Until what has to wait can perhaps be sent.
const AGAIN: Duration = Duration::from_millis(10);

pub(crate) fn write(to: &mut Out, m: &Manager, now: Instant) -> io::Result<Option<Progress>> {
    let l = &m.link;
    to.put("mlag", &Head { since: now, ifindex: l.ifindex, found: m.found, patient_until: m.patient_until, beat_at: m.beat_at, trouble: m.trouble.clone() })?;
    for (listens, sockets) in [(true, &l.listen), (false, &l.find)] {
        for (_, s) in sockets.iter().flatten() {
            to.put_with("socket", &Socket { v6: s.is_ipv6(), listens, device: s.device_index() }, &[s.as_fd()])?;
        }
    }
    if let Some(b) = &m.backup {
        to.put_with("backup", &BackupRecord { device: b.sock.device_index(), seq: b.seq, sent: b.sent.iter().copied().collect(), heard: b.heard }, &[b.sock.as_fd()])?;
    }
    let connection = |c: &Conn| {
        let (sent, received) = c.lanes.as_ref().map_or((0, 0), |(a, b)| (a.count, b.count));
        Connection { device: c.sock.device_index(), peer: c.peer, ours: c.ours, connected: c.connected, since: c.since, hello: c.hello, input: c.input.clone(), output: c.output.clone(), sent, received }
    };
    for c in &m.strangers {
        to.put_with("connection", &connection(c), &[c.sock.as_fd()])?;
    }
    let progress = match &m.session {
        Some(c) => {
            let (a, b) = UnixStream::pair()?;
            a.set_nonblocking(true)?;
            b.set_nonblocking(true)?;
            to.put_with("session", &connection(c), &[c.sock.as_fd(), b.as_fd()])?;
            Some(Progress { to: a, next: m.engine.alive_at().unwrap_or(now), again: (!c.output.is_empty()).then_some(now) })
        }
        None => None,
    };
    to.put("engine", &m.engine)?;
    Ok(progress)
}

impl Progress {
    pub fn deadline(&self) -> Instant {
        self.again.map_or(self.next, |t| t.min(self.next))
    }

    /// Send what there is to send.
    pub fn go_on(&mut self, c: &mut Conn, interval: Duration, now: Instant) -> io::Result<()> {
        if self.next <= now {
            self.next = now + interval;
            c.lanes.as_mut().expect("in a session").0.put(&Message::Alive, &mut c.output);
        }
        let before = c.output.len();
        let r = c.flush();
        self.again = (!c.output.is_empty()).then(|| now + AGAIN);
        match before - c.output.len() {
            0 => r,
            n => self.to.write_all(&(n as u32).to_le_bytes()).and(r),
        }
    }
}

/// Do the same to our idea of the connection as the old process has done to it.
pub(crate) fn follow(mut from: UnixStream, c: &mut Conn) {
    let mut all = vec![];
    // It has ended, or there is no more for now.
    let _ = from.read_to_end(&mut all);
    let sent: usize = all.as_chunks::<4>().0.iter().map(|n| u32::from_le_bytes(*n) as usize).sum();
    while c.output.len() < sent {
        c.lanes.as_mut().expect("in a session").0.put(&Message::Alive, &mut c.output);
    }
    c.output.drain(..sent);
}

fn invalid(e: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Fill one that has only got its configuration.
pub(crate) fn read(from: &mut In, m: &mut Manager) -> io::Result<()> {
    let (mut head, mut session, mut engine): (Option<Head>, Option<Conn>, Option<Engine>) = (None, None, None);
    let mut counts = (0, 0);
    while let Some(mut r) = from.next()? {
        match r.kind() {
            "mlag" => head = Some(r.get()?),
            "engine" => engine = Some(r.get()?),
            "socket" => {
                let s: Socket = r.get()?;
                let one = (m.token(), Sock::from_fd(r.fd()?, s.v6, s.device));
                let all = if s.listens { &mut m.link.listen } else { &mut m.link.find };
                all[s.v6 as usize] = Some(one);
            }
            "backup" => {
                let b: BackupRecord = r.get()?;
                let conf = m.conf.pair.as_ref().and_then(|p| p.backup.clone()).ok_or_else(|| invalid("no backup address is configured"))?;
                let sock = Sock::from_fd(r.fd()?, conf.addr.is_ipv6(), b.device);
                m.backup = Some(Backup { token: m.token(), sock, conf, seq: b.seq, sent: b.sent.into(), heard: b.heard });
            }
            kind @ ("session" | "connection") => {
                let whole = kind == "session";
                if whole {
                    m.follows = Some(r.fd()?.into());
                }
                let c: Connection = r.get()?;
                let sock = Sock::from_fd(r.fd()?, c.peer.is_ipv6(), c.device);
                let new = Conn { token: m.token(), sock, peer: c.peer, ours: c.ours, connected: c.connected, since: c.since, hello: c.hello, input: c.input, output: c.output, lanes: None };
                if whole {
                    (session, counts) = (Some(new), (c.sent, c.received));
                } else {
                    m.strangers.push(new);
                }
            }
            _ => r.unknown()?,
        }
    }
    let (Some(h), Some(engine)) = (head, engine) else { return Err(invalid("a part is missing")) };
    m.engine = engine.takes_over(m.conf.clone(), h.since);
    m.session = match (session, &m.engine.session) {
        (Some(mut c), Some(s)) => {
            // Made from the password and what both have said first.
            let (mut a, mut b) = lanes(m.password().as_deref(), &c.hello, &s.hello);
            (a.count, b.count) = counts;
            c.lanes = Some((a, b));
            Some(c)
        }
        (None, None) => None,
        _ => return Err(invalid("a session without a connection, or the other way round")),
    };
    m.link.ifindex = h.ifindex;
    (m.found, m.patient_until, m.beat_at, m.trouble) = (h.found, h.patient_until, h.beat_at, h.trouble);
    m.waits.get_or_insert_default().since = Some(h.since);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{busy, conf};
    use crate::manager::Link;
    use crate::wire::{Lane, Leaving, Way};
    use proto_rt::records::{golden, handed, records, Records};
    use proto_rt::Rng;
    use rib_api::{RibClient, RibClosed, RouteBatch, Subscription, VrfId};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::sync::Arc;

    struct NoRib;
    impl RibClient for NoRib {
        fn submit(&self, _: RouteBatch) -> Result<(), RibClosed> {
            Ok(())
        }
        fn subscribe(&self, _: Subscription) -> Result<(), RibClosed> {
            Ok(())
        }
        fn track_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn untrack_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
            Ok(())
        }
    }

    const EXTRA: &str = " backup-address 192.0.2.1\n password secret\n";

    fn manager(waits: bool) -> Manager {
        let now = Instant::now();
        let mut m = Manager::with(Arc::new(NoRib), Rng::new(1), Engine::new(1, 1, false, BTreeMap::new(), now), "/nowhere".into(), waits, now);
        m.conf = conf(EXTRA);
        m
    }

    /// One that has a session, the other end of it, and what is received there.
    fn busy_one() -> (Manager, TcpStream, Lane, Instant) {
        let sock = |s: OwnedFd, v6| Sock::from_fd(s, v6, 0);
        let any = || UdpSocket::bind("127.0.0.1:0").unwrap().into();
        let (e, now) = busy(EXTRA);
        let mut m = manager(false);
        let theirs = e.session.as_ref().unwrap().hello;
        let ours = Hello { nonce: [1; 16], ..e.hello(Way::Session).unwrap() };
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || {
            let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            s.set_nonblocking(true).unwrap();
            (s, l.accept().unwrap().0)
        };
        let conn = |s: TcpStream, lanes, output| Conn { token: 4, sock: sock(s.into(), false), peer: "192.0.2.7".parse().unwrap(), ours: true, connected: true, since: now, hello: ours, input: vec![1, 2], output, lanes };
        let ((a, there), (b, _)) = (connect(), connect());
        there.set_nonblocking(true).unwrap();
        let (mut lane, other) = lanes(Some("secret"), &ours, &theirs);
        let mut output = vec![];
        (0..5).for_each(|_| lane.put(&Message::Complete, &mut output));
        m.session = Some(conn(a, Some((lane, other)), output));
        m.strangers.push(conn(b, None, vec![]));
        m.link = Link { ifindex: 7, listen: [Some((1, sock(any(), false))), None], find: [None, Some((2, sock(any(), true)))] };
        m.found = Some(At(now, ("192.0.2.7".parse().unwrap(), theirs.id)));
        m.backup = Some(Backup { token: 3, sock: sock(any(), false), conf: m.conf.pair.clone().unwrap().backup.unwrap(), seq: 9, sent: [At(now, 8), At(now, 9)].into(), heard: (4, 5) });
        m.engine = e;
        (m, there, lanes(Some("secret"), &theirs, &ours).1, now)
    }

    fn all(m: &Manager, now: Instant) -> Records {
        records(|to| write(to, m, now).map(drop))
    }

    #[test]
    fn records_of_the_first_version() {
        let (m, there, ..) = busy_one();
        let now = all(&m, Instant::now());
        assert!(!format!("{now:?}").contains("secret"));
        golden("src/handover.json", &now, there.as_fd(), |i| {
            let mut m = manager(true);
            read(i, &mut m).unwrap();
            all(&m, m.waits.as_ref().unwrap().since.unwrap())
        });
    }

    /// However much the old process sends after it has written everything down, the new one goes
    /// on right behind it.
    #[test]
    fn signs_of_life_in_between() {
        for more in [0, 1100, 1300, 1500, 3000] {
            let (mut old, mut there, mut lane, now) = busy_one();
            let mut c = old.session.take().unwrap();
            (0..more).for_each(|_| c.lanes.as_mut().unwrap().0.put(&Message::Shut(vec![999; 1000]), &mut c.output));
            old.session = Some(c);
            let mut progress = None;
            let mut i = handed(|to| write(to, &old, now).map(|p| progress = p));
            let mut new = manager(true);
            read(&mut i, &mut new).unwrap();
            let (mut p, mut c) = (progress.unwrap(), old.session.take().unwrap());
            let (mut line, mut buf) = (vec![], [0; 50_000]);
            for _ in 0..20 {
                p.next = now;
                p.go_on(&mut c, 2 * AGAIN, now).unwrap();
                assert_eq!(p.deadline(), now + if c.output.is_empty() { 2 * AGAIN } else { AGAIN });
                line.extend(there.read(&mut buf).map_or(&[][..], |n| &buf[..n]));
            }
            drop((p, c, old));
            let mut c = new.session.take().unwrap();
            follow(new.follows.take().unwrap(), &mut c);
            c.lanes.as_mut().unwrap().0.put(&Message::Bye(Leaving::Back), &mut c.output);
            while !c.output.is_empty() {
                c.flush().unwrap();
                line.extend(there.read(&mut buf).map_or(&[][..], |n| &buf[..n]));
            }
            drop((c, new));
            there.set_nonblocking(false).unwrap();
            there.read_to_end(&mut line).unwrap();
            let mut got = vec![];
            while let Some(m) = lane.take(&mut line).unwrap() {
                got.push(m.unwrap());
            }
            let count = |m: &Message| got.iter().filter(|g| *g == m).count();
            // Those that had to wait behind the rest are of no use any more.
            let alive = count(&Message::Alive);
            assert!(alive == 20 || more > 0 && alive < 20);
            assert_eq!((count(&Message::Complete), count(&Message::Shut(vec![999; 1000]))), (5, more));
            assert_eq!((got.last(), got.len()), (Some(&Message::Bye(Leaving::Back)), 6 + more + alive));
        }
    }
}
