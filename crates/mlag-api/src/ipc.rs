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
    // The service may keep the sink for a while.
    let tx = Arc::new(Mutex::new(Some(tx)));
    let queue = tx.clone();
    let sink = move |e| {
        if waiting.fetch_add(1, SeqCst) >= MAX_QUEUE || lock(&queue).as_ref().is_none_or(|q| q.send(e).is_err()) {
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
    *lock(&tx) = None;
    let _ = s.shutdown(Shutdown::Both);
    let _ = writer.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Answers each entry with the same one, and keeps the sink of its client.
    #[derive(Clone)]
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

    #[test]
    fn messages_stay_as_they_are() {
        let file = |n| format!("{}/src/{n}.hex", env!("CARGO_MANIFEST_DIR"));
        let k = |source: &str| ("red".to_string(), source.parse().unwrap(), "ff0e::1".parse().unwrap());
        let e = Entry { cost: 300, forwarder: true };
        golden(&file("hello"), &[false, true]);
        golden(&file("changes"), &[Some((k("::"), Some(e))), Some((k("192.0.2.1"), None)), Change::None]);
        let mut all: Vec<Event> = [Role::None, Role::Primary, Role::Secondary].map(|role| Event::Pair(Some(Pair { role, ..Pair::default() }))).into();
        all.extend([
            Event::Pair(None),
            Event::Pair(Some(Pair { role: Role::Primary, peer: true, ready: true, peerlink: "peer0".into(), local: Some("192.0.2.1".parse().unwrap()), anycast: Some("2001:db8::1".parse().unwrap()), addresses: vec!["10.0.0.1".parse().unwrap()] })),
            Event::Entry(k("2001:db8::1"), Some(Entry { cost: u32::MAX, forwarder: false })),
            Event::Entry(k("::"), None),
            Event::Closed,
        ]);
        golden(&file("events"), &all);
    }

    /// As a service that hands over its work: it does not forget a client any more.
    #[test]
    fn ends_while_the_sink_is_kept() {
        struct Keeps(Echo);
        impl Mlag for Keeps {
            fn connect(&self, ipv6: bool, sink: EventSink) -> Result<Box<dyn Client>, Closed> {
                std::mem::forget(self.0.connect(ipv6, sink)?);
                Ok(Box::new(Conn(Arc::default())))
            }
        }
        let path = std::env::temp_dir().join(format!("mlag-ipc-keeps-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let echo = Echo(Arc::default());
        let server = serve(UnixListener::bind(&path).unwrap(), Arc::new(Keeps(echo.clone())), Arc::new(|| {})).unwrap();
        let (tx, rx) = channel();
        let _c = connect(&path, false, Box::new(move |e| drop(tx.send(e)))).unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (done, ended) = channel();
        std::thread::spawn(move || {
            drop(server);
            let _ = done.send(());
        });
        ended.recv_timeout(Duration::from_secs(5)).expect("it does not end");
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Event::Closed));
        assert!(lock(&echo.0).is_some());
        let _ = std::fs::remove_file(&path);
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
