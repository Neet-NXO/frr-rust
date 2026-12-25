//! The service for clients in other processes, over a Unix socket.

use crate::*;
use rib_api::wire::*;
use std::io::{self, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

/// Events that wait for a client before it is disconnected.
const MAX_QUEUE: usize = 1 << 20;

/// The first message is whether the client is for IPv6, then come entries. None at all:
/// complete.
type Change = Option<(EntryKey, Option<Entry>)>;

struct Remote {
    s: Mutex<UnixStream>,
    /// Dropped: no more events.
    done: Arc<AtomicBool>,
}

/// Connect to the service at `path`. `sink` runs on a thread of the connection.
pub fn connect(path: &Path, ipv6: bool, mut sink: EventSink) -> io::Result<Box<dyn Client>> {
    let mut s = dial(path, USE)?;
    let input = s.try_clone()?;
    send(&mut s, &ipv6)?;
    let done = Arc::new(AtomicBool::new(false));
    let end = done.clone();
    std::thread::Builder::new().name("mlag-events".into()).spawn(move || {
        let mut input = BufReader::new(input);
        let mut buf = vec![];
        while let Ok(Some(e)) = read_message::<Event>(&mut input, &mut buf) {
            if end.load(SeqCst) {
                return;
            }
            if e == Event::Closed {
                break;
            }
            sink(e);
        }
        if !end.load(SeqCst) {
            sink(Event::Closed);
        }
    })?;
    Ok(Box::new(Remote { s: Mutex::new(s), done }))
}

fn send(s: &mut UnixStream, v: &impl Serialize) -> io::Result<()> {
    let mut buf = vec![];
    put_message(v, &mut buf);
    s.write_all(&buf)
}

impl Client for Remote {
    fn set_entry(&self, k: EntryKey, e: Option<Entry>) -> Result<(), Closed> {
        send(&mut lock(&self.s), &Some((k, e))).map_err(|_| Closed)
    }
    fn complete(&self) -> Result<(), Closed> {
        send(&mut lock(&self.s), &Change::None).map_err(|_| Closed)
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.done.store(true, SeqCst);
        let _ = lock(&self.s).shutdown(Shutdown::Both);
    }
}

/// Serve on `listener` until the result is dropped.
pub fn serve(listener: UnixListener, mlag: Arc<dyn Mlag>, start: ThreadStart) -> io::Result<Acceptor> {
    let begin = start.clone();
    Acceptor::start("mlag-client", listener, start, move |s| {
        if let Err(e) = session(s, &*mlag, &begin) {
            eprintln!("client of MLAG: {e}");
        }
    })
}

fn session(s: UnixStream, mlag: &dyn Mlag, start: &ThreadStart) -> io::Result<()> {
    let mut input = BufReader::new(s.try_clone()?);
    let mut buf = vec![];
    let Some(ipv6) = read_message::<bool>(&mut input, &mut buf)? else { return Ok(()) };
    let (tx, rx) = channel::<Event>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let (left, begin, mut out, end) = (waiting.clone(), start.clone(), s.try_clone()?, s.try_clone()?);
    let writer = std::thread::Builder::new().name("mlag-events".into()).spawn(move || {
        begin();
        while let Ok(e) = rx.recv() {
            left.fetch_sub(1, SeqCst);
            if send(&mut out, &e).is_err() || e == Event::Closed {
                break;
            }
        }
        let _ = out.shutdown(Shutdown::Both);
    })?;
    let sink = move |e| {
        if waiting.fetch_add(1, SeqCst) >= MAX_QUEUE || tx.send(e).is_err() {
            let _ = end.shutdown(Shutdown::Both);
        }
    };
    if let Ok(c) = mlag.connect(ipv6, Box::new(sink)) {
        while let Ok(Some(m)) = read_message::<Change>(&mut input, &mut buf) {
            if m.map_or_else(|| c.complete(), |(k, e)| c.set_entry(k, e)).is_err() {
                break;
            }
        }
    }
    let _ = s.shutdown(Shutdown::Both);
    let _ = writer.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Answers each entry with the same one, and keeps the sink of its client.
    struct Echo(Arc<Mutex<Option<EventSink>>>);
    struct Conn(Arc<Mutex<Option<EventSink>>>);
    impl Mlag for Echo {
        fn connect(&self, ipv6: bool, mut sink: EventSink) -> Result<Box<dyn Client>, Closed> {
            sink(Event::Pair(Some(Pair { peer: ipv6, ..Pair::default() })));
            *lock(&self.0) = Some(sink);
            Ok(Box::new(Conn(self.0.clone())))
        }
    }
    impl Client for Conn {
        fn set_entry(&self, k: EntryKey, e: Option<Entry>) -> Result<(), Closed> {
            lock(&self.0).as_mut().unwrap()(Event::Entry(k, e));
            Ok(())
        }
        fn complete(&self) -> Result<(), Closed> {
            lock(&self.0).as_mut().unwrap()(Event::Pair(None));
            Ok(())
        }
    }
    impl Drop for Conn {
        fn drop(&mut self) {
            *lock(&self.0) = None;
        }
    }

    /// The other end may be of another version.
    #[test]
    fn same_as_in_the_last_release() {
        let file = |f: &str| format!("{}/src/{f}.hex", env!("CARGO_MANIFEST_DIR"));
        let ip = |a: &str| a.parse().unwrap();
        let keys: [EntryKey; 2] = [("red".into(), ip("192.0.2.1"), ip("239.1.1.1")), (String::new(), ip("2001:db8::1"), ip("ff3e::1"))];
        let e = Entry { cost: 300, forwarder: true };
        golden(&file("first"), &[false, true]);
        golden::<Change>(&file("changes"), &[None, Some((keys[0].clone(), Some(e))), Some((keys[1].clone(), None))]);
        let pair = Pair { role: Role::Secondary, peer: true, ready: true, peerlink: "bond1".into(), local: Some(ip("10.0.0.1")), anycast: Some(ip("2001:db8::7")), addresses: vec![ip("10.0.0.2")] };
        golden(&file("events"), &[
            Event::Pair(None),
            Event::Pair(Some(Pair::default())),
            Event::Pair(Some(Pair { role: Role::Primary, ..pair.clone() })),
            Event::Pair(Some(pair)),
            Event::Entry(keys[0].clone(), Some(e)),
            Event::Entry(keys[1].clone(), None),
            Event::Closed,
        ]);
    }

    #[test]
    fn there_and_back() {
        const SOON: Duration = Duration::from_secs(5);
        let path = std::env::temp_dir().join(format!("mlag-ipc-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let state = Arc::default();
        let server = serve(l, Arc::new(Echo(Arc::clone(&state))), Arc::new(|| {})).unwrap();
        let (tx, rx) = channel();
        let c = connect(&path, true, Box::new(move |e| drop(tx.send(e)))).unwrap();
        assert_eq!(rx.recv_timeout(SOON), Ok(Event::Pair(Some(Pair { peer: true, ..Pair::default() }))));
        let k = ("red".to_string(), "2001:db8::1".parse().unwrap(), "ff0e::1".parse().unwrap());
        for e in [Some(Entry { cost: u32::MAX, forwarder: true }), None] {
            c.set_entry(k.clone(), e).unwrap();
            assert_eq!(rx.recv_timeout(SOON), Ok(Event::Entry(k.clone(), e)));
        }
        c.complete().unwrap();
        assert_eq!(rx.recv_timeout(SOON), Ok(Event::Pair(None)));
        drop(c);
        let end = std::time::Instant::now() + SOON;
        while lock(&state).is_some() {
            assert!(std::time::Instant::now() < end, "the client is not forgotten");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (tx, rx) = channel();
        let _c = connect(&path, false, Box::new(move |e| drop(tx.send(e)))).unwrap();
        rx.recv_timeout(SOON).unwrap();
        drop(server);
        assert_eq!(rx.recv_timeout(SOON), Ok(Event::Closed));
        let _ = std::fs::remove_file(&path);
    }
}
