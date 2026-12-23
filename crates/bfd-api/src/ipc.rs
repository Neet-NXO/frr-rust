//! BFD for protocols in other processes, over a Unix socket.
//!
//! [`connect`] gives a [`BfdClient`] that behaves like one in BFD's own process.
//! When BFD goes away its calls fail, and no events come: that says nothing about
//! the sessions. Connect to the next BFD and register them again. When a client
//! goes away in any manner, its sessions are deregistered.
//!
//! Every event is written at once. A client that does not read never delays BFD:
//! its events are queued, and it is disconnected if it stays behind.

use crate::*;
use rib_api::wire::*;
use rib_api::{wire_enum, wire_struct};
use std::collections::HashMap;
use std::io::{self, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Events that wait for a client before it is disconnected.
const MAX_QUEUE: usize = 1 << 16;

/// The number tells registrations of the same session apart, so that events of
/// one that has ended can be recognized.
#[derive(Clone, Debug, PartialEq)]
enum Request {
    Hello(String),
    Register(SessionKey, SessionParams, u64),
    Deregister(SessionKey),
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Notice {
    event: BfdEvent,
    registration: u64,
}

wire_enum! {
    Request { 0 => Hello(a), 1 => Register(a, b, c), 2 => Deregister(a) }
    SessionState { 0 => AdminDown, 1 => Down, 2 => Init, 3 => Up }
}
wire_struct! {
    SessionKey { peer, local, ifindex, vrf, multihop }
    SessionParams { profile, min_tx_ms, min_rx_ms, detect_mult, min_ttl, control_plane_independent }
    BfdEvent { key, state, previous, diag, remote_control_plane_independent }
    Notice { event, registration }
}

impl Wire for Diag {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(*self as u8)
    }
    fn get(r: &mut Reader) -> Option<Diag> {
        r.byte().map(Diag::from_wire)
    }
}

// ---- client ----

type Registered = Arc<Mutex<HashMap<SessionKey, u64>>>;

struct Remote {
    out: Mutex<(UnixStream, u64)>,
    registered: Registered,
    reader: Option<JoinHandle<()>>,
}

/// Connect to the BFD that serves `path`. `sink` runs on a thread of the connection.
pub fn connect(path: &Path, name: &str, mut sink: EventSink) -> io::Result<Box<dyn BfdClient>> {
    let s = dial(path, USE)?;
    let input = s.try_clone()?;
    let registered = Registered::default();
    let known = registered.clone();
    let mut c = Remote {
        out: Mutex::new((s, 0)),
        registered,
        reader: None,
    };
    c.send(&mut lock(&c.out).0, Request::Hello(name.into()))
        .map_err(|_| io::ErrorKind::ConnectionReset)?;
    let reader = std::thread::Builder::new()
        .name("bfd-events".into())
        .spawn(move || {
            let mut input = BufReader::new(input);
            let mut buf = vec![];
            loop {
                match read_message::<Notice>(&mut input, &mut buf) {
                    Ok(Some(n)) => {
                        // Held meanwhile: nothing may follow a deregistration.
                        let known = lock(&known);
                        if known.get(&n.event.key) == Some(&n.registration) {
                            sink(n.event);
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("connection to BFD: {e}");
                        break;
                    }
                }
            }
            // Calls must fail from now on.
            let _ = input.get_ref().shutdown(Shutdown::Both);
        })?;
    c.reader = Some(reader);
    Ok(Box::new(c))
}

impl Remote {
    fn send(&self, s: &mut UnixStream, r: Request) -> Result<(), BfdClosed> {
        let mut buf = vec![];
        put_message(&r, &mut buf);
        s.write_all(&buf).map_err(|_| BfdClosed)
    }
}

impl BfdClient for Remote {
    fn register(&self, key: SessionKey, params: SessionParams) -> Result<(), BfdClosed> {
        let mut g = lock(&self.out);
        let (s, last) = &mut *g;
        *last += 1;
        let n = *lock(&self.registered).entry(key).or_insert(*last);
        self.send(s, Request::Register(key, params, n))
    }
    fn deregister(&self, key: &SessionKey) -> Result<(), BfdClosed> {
        let mut g = lock(&self.out);
        lock(&self.registered).remove(key);
        self.send(&mut g.0, Request::Deregister(*key))
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        lock(&self.registered).clear();
        let _ = lock(&self.out).0.shutdown(Shutdown::Both);
        if let Some(t) = self
            .reader
            .take()
            .filter(|t| t.thread().id() != std::thread::current().id())
        {
            let _ = t.join();
        }
    }
}

// ---- server ----

/// Serve BFD on `listener` until the result is dropped.
pub fn serve(
    listener: UnixListener,
    bfd: Arc<dyn Bfd>,
    start: ThreadStart,
) -> io::Result<Acceptor> {
    let begin = start.clone();
    Acceptor::start("bfd-client", listener, start, move |s| {
        if let Err(e) = session(s, &*bfd, &begin) {
            eprintln!("client of BFD: {e}");
        }
    })
}

fn session(s: UnixStream, bfd: &dyn Bfd, start: &ThreadStart) -> io::Result<()> {
    let mut input = BufReader::new(s.try_clone()?);
    let mut buf = vec![];
    let name = match read_message(&mut input, &mut buf)? {
        Some(Request::Hello(n)) => n,
        None => return Ok(()),
        _ => return Err(wrong_data()),
    };
    let (tx, rx) = sync_channel::<Notice>(MAX_QUEUE);
    let (mut out, begin) = (s.try_clone()?, start.clone());
    let writer = std::thread::Builder::new()
        .name("bfd-events".into())
        .spawn(move || {
            begin();
            let mut buf = vec![];
            while let Ok(n) = rx.recv() {
                buf.clear();
                put_message(&n, &mut buf);
                if out.write_all(&buf).is_err() {
                    break;
                }
            }
            // BFD has ended, or the client.
            let _ = out.shutdown(Shutdown::Both);
        })?;

    let registered = Registered::default();
    let (known, end) = (registered.clone(), s.try_clone()?);
    let sink = move |event: BfdEvent| {
        let Some(&registration) = lock(&known).get(&event.key) else {
            return;
        };
        if tx
            .try_send(Notice {
                event,
                registration,
            })
            .is_err()
        {
            let _ = end.shutdown(Shutdown::Both);
        }
    };
    let mut result = Ok(());
    if let Ok(c) = bfd.connect(&name, Box::new(sink)) {
        loop {
            let done = match read_message(&mut input, &mut buf) {
                Ok(Some(Request::Register(k, p, n))) => {
                    lock(&registered).insert(k, n);
                    c.register(k, p)
                }
                Ok(Some(Request::Deregister(k))) => {
                    lock(&registered).remove(&k);
                    c.deregister(&k)
                }
                Ok(Some(Request::Hello(_))) => {
                    result = Err(wrong_data());
                    break;
                }
                Ok(None) => break,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            if done.is_err() {
                break;
            }
        }
        // Dropping `c` deregisters everything and ends the sink, and so the writer.
    }
    let _ = s.shutdown(Shutdown::Both);
    let _ = writer.join();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBfd;
    use std::sync::mpsc::{channel, Receiver};
    use std::time::{Duration, Instant};

    struct Setup {
        path: std::path::PathBuf,
        bfd: MockBfd,
        listener: UnixListener,
        server: Option<Acceptor>,
    }

    fn setup(name: &str) -> Setup {
        let path = std::env::temp_dir().join(format!("bfd-ipc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let bfd = MockBfd::new();
        let server = serve(
            listener.try_clone().unwrap(),
            Arc::new(bfd.clone()),
            Arc::new(|| {}),
        )
        .unwrap();
        Setup {
            path,
            bfd,
            listener,
            server: Some(server),
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    impl Setup {
        fn client(&self) -> (Box<dyn BfdClient>, Receiver<BfdEvent>) {
            let (tx, rx) = channel();
            let c = connect(
                &self.path,
                "test",
                Box::new(move |e| {
                    let _ = tx.send(e);
                }),
            )
            .unwrap();
            (c, rx)
        }
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    const SOON: Duration = Duration::from_secs(5);

    fn key(n: u8) -> SessionKey {
        SessionKey::single_hop(IpAddr::from([192, 0, 2, n]), 3, VrfId::DEFAULT)
    }

    #[test]
    fn encoding() {
        let k = SessionKey::multihop(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            VrfId(7),
        );
        let p = SessionParams {
            control_plane_independent: true,
            ..SessionParams::default()
                .profile("fast")
                .intervals(3, 50, 70)
                .min_ttl(250)
        };
        for r in [
            Request::Hello("ospf".into()),
            Request::Register(k, p, 1 << 40),
            Request::Deregister(key(1)),
        ] {
            let mut b = vec![];
            r.put(&mut b);
            let mut rd = Reader(&b);
            assert_eq!(Request::get(&mut rd), Some(r));
            assert!(rd.0.is_empty());
            for n in 0..b.len() {
                assert_eq!(Request::get(&mut Reader(&b[..n])), None);
            }
        }
        let event = BfdEvent {
            key: k,
            state: SessionState::Down,
            previous: SessionState::Up,
            diag: Diag::NeighborDown,
            remote_control_plane_independent: true,
        };
        let mut b = vec![];
        Notice {
            event,
            registration: 5,
        }
        .put(&mut b);
        assert_eq!(
            Notice::get(&mut Reader(&b)),
            Some(Notice {
                event,
                registration: 5
            })
        );
    }

    #[test]
    fn sessions() {
        let s = setup("sessions");
        let (c, rx) = s.client();
        let params = SessionParams::default().profile("fast");
        c.register(key(1), params.clone()).unwrap();
        let first = rx.recv_timeout(SOON).unwrap();
        assert_eq!(
            (first.key, first.state, first.previous),
            (key(1), SessionState::Down, SessionState::Down)
        );
        assert_eq!(s.bfd.sessions(), [(key(1), params)]);
        s.bfd.set(key(1).peer, SessionState::Up);
        assert_eq!(rx.recv_timeout(SOON).unwrap().state, SessionState::Up);
        // Other parameters for the same session keep its events coming.
        c.register(key(1), SessionParams::default()).unwrap();
        until("parameters", || {
            s.bfd.sessions()[0].1 == SessionParams::default()
        });
        s.bfd.set(key(1).peer, SessionState::Down);
        let e = rx.recv_timeout(SOON).unwrap();
        assert!(e.failed() && e.diag == Diag::ControlExpired);

        c.deregister(&key(1)).unwrap();
        until("no session", || s.bfd.sessions().is_empty());
        // Two clients are independent of each other.
        let (d, _rx) = s.client();
        d.register(key(1), SessionParams::default()).unwrap();
        c.register(key(2), SessionParams::default()).unwrap();
        until("both", || s.bfd.sessions().len() == 2);
        drop(c);
        until("one", || s.bfd.sessions().len() == 1);
    }

    #[test]
    fn nothing_after_deregistration() {
        let s = setup("after");
        let (c, rx) = s.client();
        for i in 0..200 {
            c.register(key(1), SessionParams::default()).unwrap();
            assert_eq!(
                rx.recv_timeout(SOON).unwrap().state,
                SessionState::Down,
                "{i}"
            );
            // An event may be on its way now.
            s.bfd.set(key(1).peer, SessionState::Up);
            c.deregister(&key(1)).unwrap();
            while rx.try_recv().is_ok() {}
            until("no session", || s.bfd.sessions().is_empty());
        }
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    }

    #[test]
    fn restart() {
        let mut s = setup("restart");
        let (c, rx) = s.client();
        c.register(key(1), SessionParams::default()).unwrap();
        rx.recv_timeout(SOON).unwrap();
        let mut watch = dial(&s.path, WATCH).unwrap();
        s.server = None;
        assert_eq!(io::Read::read(&mut watch, &mut [0]).unwrap(), 0);
        // No event claims that the session has failed.
        assert!(rx.recv_timeout(SOON).is_err());
        assert_eq!(c.register(key(2), SessionParams::default()), Err(BfdClosed));
        assert!(s.bfd.sessions().is_empty());
        // Connections wait for the next server.
        let path = s.path.clone();
        let t = std::thread::spawn(move || connect(&path, "again", Box::new(|_| {})).map(drop));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!t.is_finished());
        s.server = Some(
            serve(
                s.listener.try_clone().unwrap(),
                Arc::new(s.bfd.clone()),
                Arc::new(|| {}),
            )
            .unwrap(),
        );
        t.join().unwrap().unwrap();
    }

    /// A client that does not read is disconnected, and BFD never waits for it.
    #[test]
    fn stuck_client() {
        let s = setup("stuck");
        let mut c = dial(&s.path, USE).unwrap();
        let mut b = vec![];
        put_message(&Request::Hello("stuck".into()), &mut b);
        put_message(
            &Request::Register(key(1), SessionParams::default(), 1),
            &mut b,
        );
        c.write_all(&b).unwrap();
        until("session", || s.bfd.sessions().len() == 1);
        let mut longest = Duration::ZERO;
        for i in 0..MAX_QUEUE + 50_000 {
            let t = Instant::now();
            s.bfd.set(
                key(1).peer,
                if i % 2 == 0 {
                    SessionState::Up
                } else {
                    SessionState::Down
                },
            );
            longest = longest.max(t.elapsed());
        }
        until("disconnected", || s.bfd.sessions().is_empty());
        assert!(longest < Duration::from_millis(500), "{longest:?}");
    }
}
