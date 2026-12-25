//! The service for IGPs in other processes, over a Unix socket.
//!
//! [`connect`] gives an [`LdpSync`] like the one in LDP's own process. When LDP
//! goes away no events come any more; the state of the interfaces is to be
//! forgotten then, since the next LDP reports all of them again.
//!
//! A client first says whether it wants labels; if so, it sends lists of tunnels. If not, it
//! gets the interfaces that are in sync, then number 0, which no interface has, and then the
//! changes.
//!
//! These messages stay as they are: see [`rib_api::wire`].

use crate::{Asking, LdpSync, Tunnel, TunnelSink};
use serde::de::DeserializeOwned;
use serde::Serialize;
use rib_api::wire::*;
use std::collections::BTreeSet;
use std::io::{self, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Events that wait for a client before it is disconnected.
const MAX_QUEUE: usize = 1 << 16;
/// The same for labels, of which there can be one for each route.
const MAX_LABELS: usize = 1 << 22;
/// How long LDP may take to say which interfaces are in sync.
const ANSWER: Duration = Duration::from_secs(5);

struct Remote {
    path: PathBuf,
    /// From `connect`, for the first watch.
    first: Mutex<Option<UnixStream>>,
}

/// Connect to the LDP that serves `path`.
pub fn connect(path: &Path) -> io::Result<Arc<dyn LdpSync>> {
    let first = dial(path, USE)?;
    Ok(Arc::new(Remote {
        path: path.into(),
        first: Mutex::new(Some(first)),
    }))
}

impl Remote {
    /// Have a connection of its own, and give everything that arrives to `sink`.
    fn open<T: DeserializeOwned + 'static>(&self, labels: bool, sink: impl Fn(T) + Send + 'static) -> Watch {
        let first = lock(&self.first).take();
        let ended = Arc::new(AtomicBool::new(false));
        let mut w = Watch {
            s: None,
            ended: ended.clone(),
            reader: None,
        };
        let s = first.map_or_else(|| dial(&self.path, USE), Ok);
        if let Ok((mut s, input)) = s.and_then(|s| Ok((s.try_clone()?, s))) {
            let _ = send(&mut s, &labels);
            w.s = Some(s);
            let t = std::thread::Builder::new()
                .name("ldp-client".into())
                .spawn(move || {
                    let mut input = BufReader::new(input);
                    let mut buf = vec![];
                    while let Ok(Some(e)) = read_message::<T>(&mut input, &mut buf) {
                        if ended.load(SeqCst) {
                            break;
                        }
                        sink(e);
                    }
                });
            w.reader = t.ok();
        }
        w
    }
}

fn send(s: &mut UnixStream, v: &impl Serialize) -> io::Result<()> {
    let mut buf = vec![];
    put_message(v, &mut buf);
    s.write_all(&buf)
}

struct Watch {
    s: Option<UnixStream>,
    ended: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl LdpSync for Remote {
    /// If LDP has gone there are no events.
    fn watch(&self, sink: Box<dyn Fn(u32, bool) + Send + Sync>) -> Box<dyn Send + Sync> {
        let (tx, rx) = channel::<()>();
        let tx = Mutex::new(Some(tx));
        let w = self.open(false, move |(ifindex, up)| match ifindex {
            0 => *lock(&tx) = None,
            i => sink(i, up),
        });
        // Until that is dropped.
        let _ = rx.recv_timeout(ANSWER);
        Box::new(w)
    }
    fn remote_labels(&self, sink: TunnelSink) -> Box<dyn Asking> {
        Box::new(self.open(true, move |(t, l)| sink(t, l)))
    }
}

impl Asking for Watch {
    fn want(&self, all: BTreeSet<Tunnel>) {
        if let Some(mut s) = self.s.as_ref().and_then(|s| s.try_clone().ok()) {
            let _ = send(&mut s, &all.into_iter().collect::<Vec<_>>());
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.ended.store(true, SeqCst);
        if let Some(s) = &self.s {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(t) = self
            .reader
            .take()
            .filter(|t| t.thread().id() != std::thread::current().id())
        {
            let _ = t.join();
        }
    }
}

/// Serve the state of the interfaces on `listener` until the result is dropped.
pub fn serve(
    listener: UnixListener,
    ldp: Arc<dyn LdpSync>,
    start: ThreadStart,
) -> io::Result<Acceptor> {
    let begin = start.clone();
    Acceptor::start("ldp-client", listener, start, move |s| {
        if let Err(e) = session(s, &*ldp, &begin) {
            eprintln!("client of LDP: {e}");
        }
    })
}

fn session(s: UnixStream, ldp: &dyn LdpSync, start: &ThreadStart) -> io::Result<()> {
    let mut input = BufReader::new(s.try_clone()?);
    let mut buf = vec![];
    match read_message::<bool>(&mut input, &mut buf)? {
        None => Ok(()),
        Some(false) => {
            let (out, writer) = writer(&s, MAX_QUEUE, start)?;
            let out = Arc::new(out);
            let news = out.clone();
            let sub = ldp.watch(Box::new(move |ifindex, up| news((ifindex, up))));
            out((0, true));
            drop(out);
            // The client sends nothing more; this is its end.
            let _ = read_message::<bool>(&mut input, &mut buf);
            drop(sub);
            let _ = s.shutdown(Shutdown::Both);
            let _ = writer.join();
            Ok(())
        }
        Some(true) => {
            let (out, writer) = writer(&s, MAX_LABELS, start)?;
            let ask = ldp.remote_labels(Box::new(move |t, l| out((t, l))));
            while let Ok(Some(all)) = read_message::<Vec<Tunnel>>(&mut input, &mut buf) {
                ask.want(all.into_iter().collect());
            }
            drop(ask);
            let _ = s.shutdown(Shutdown::Both);
            let _ = writer.join();
            Ok(())
        }
    }
}

type Sender<T> = Box<dyn Fn(T) + Send + Sync>;

/// A thread that writes what the result is called with. Who does not read is
/// disconnected.
fn writer<T: Serialize + Send + 'static>(
    s: &UnixStream,
    max: usize,
    start: &ThreadStart,
) -> io::Result<(Sender<T>, JoinHandle<()>)> {
    let (tx, rx) = channel::<T>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let left = waiting.clone();
    let (mut out, begin, end) = (s.try_clone()?, start.clone(), s.try_clone()?);
    let t = std::thread::Builder::new()
        .name("ldp-sync".into())
        .spawn(move || {
            begin();
            while let Ok(e) = rx.recv() {
                left.fetch_sub(1, SeqCst);
                if send(&mut out, &e).is_err() {
                    break;
                }
            }
            let _ = out.shutdown(Shutdown::Both);
        })?;
    let send = move |e| {
        if waiting.fetch_add(1, SeqCst) >= max || tx.send(e).is_err() {
            let _ = end.shutdown(Shutdown::Both);
        }
    };
    Ok((Box::new(send), t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RemoteLabels;
    use std::collections::BTreeMap;
    use std::sync::mpsc::Receiver;
    use std::time::Duration;

    type Sink = Box<dyn Fn(u32, bool) + Send + Sync>;

    /// All kinds of messages.
    #[derive(Serialize)]
    #[serde(untagged)]
    enum Message {
        WantsLabels(bool),
        Want(Vec<Tunnel>),
        Interface((u32, bool)),
        Labels((Tunnel, Option<RemoteLabels>)),
    }

    #[test]
    fn encoding() {
        let t = |s: &str| -> Tunnel { ([9, 8, 7, 6].into(), s.parse().unwrap()) };
        let l = RemoteLabels {
            label: 1_048_575,
            hops: vec![([10, 0, 0, 1].into(), 3), ("2001:db8::1".parse().unwrap(), 300)],
        };
        golden(
            concat!(env!("CARGO_MANIFEST_DIR"), "/src/messages.hex"),
            &[
                Message::WantsLabels(false),
                Message::WantsLabels(true),
                Message::Want(vec![]),
                Message::Want(vec![t("10.0.0.0/8"), t("2001:db8::/33")]),
                Message::Interface((1000, true)),
                Message::Interface((1, false)),
                Message::Interface((0, true)),
                Message::Labels((t("10.0.0.0/8"), Some(l))),
                Message::Labels((t("0.0.0.0/0"), Some(RemoteLabels::default()))),
                Message::Labels((t("1.1.1.1/32"), None)),
            ],
        );
    }

    #[derive(Default)]
    struct Fake(Arc<Mutex<(BTreeMap<u32, Sink>, u32)>>);
    struct Sub(u32, Arc<Mutex<(BTreeMap<u32, Sink>, u32)>>);

    impl LdpSync for Fake {
        fn watch(&self, sink: Sink) -> Box<dyn Send + Sync> {
            // Enough that a client that does not wait would not get all in time.
            (1..=1000).for_each(|i| sink(i, true));
            let mut g = lock(&self.0);
            g.1 += 1;
            let n = g.1;
            g.0.insert(n, sink);
            Box::new(Sub(n, self.0.clone()))
        }
        fn remote_labels(&self, sink: TunnelSink) -> Box<dyn Asking> {
            Box::new(Echo(sink))
        }
    }
    /// Knows one label, and forgets it when nobody wants it.
    struct Echo(TunnelSink);
    impl Asking for Echo {
        fn want(&self, all: BTreeSet<Tunnel>) {
            let l = RemoteLabels {
                label: all.len() as u32,
                hops: vec![([10, 0, 0, 1].into(), 17)],
            };
            match all.first() {
                Some(t) => (self.0)(*t, Some(l)),
                None => (self.0)(([0; 4].into(), "::/0".parse().unwrap()), None),
            }
        }
    }
    impl Drop for Sub {
        fn drop(&mut self) {
            lock(&self.1).0.remove(&self.0);
        }
    }

    fn watch(c: &dyn LdpSync) -> (Box<dyn Send + Sync>, Receiver<(u32, bool)>) {
        let (tx, rx) = channel();
        (
            c.watch(Box::new(move |i, up| {
                let _ = tx.send((i, up));
            })),
            rx,
        )
    }

    #[test]
    fn events() {
        const SOON: Duration = Duration::from_secs(5);
        let path = std::env::temp_dir().join(format!("ldp-ipc-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let fake = Arc::new(Fake::default());
        let server = serve(listener, fake.clone(), Arc::new(|| {})).unwrap();
        let c = connect(&path).unwrap();
        let ((a, ra), (_b, rb)) = (watch(&*c), watch(&*c));
        for r in [&ra, &rb] {
            assert!(r.try_iter().eq((1..=1000).map(|i| (i, true))), "there at once, and nothing else");
        }
        let clients = || lock(&fake.0).0.len();
        let wait = |n| {
            (0..5000).any(|_| {
                clients() == n || {
                    std::thread::sleep(Duration::from_millis(1));
                    false
                }
            })
        };
        assert!(wait(2));
        lock(&fake.0).0.values().for_each(|s| s(7, false));
        for r in [&ra, &rb] {
            assert_eq!(r.recv_timeout(SOON), Ok((7, false)));
        }
        let (tx, labels) = channel();
        let ask = c.remote_labels(Box::new(move |t, l| drop(tx.send((t, l)))));
        let t: Tunnel = ([9; 4].into(), "10.0.0.0/8".parse().unwrap());
        ask.want([t].into());
        let l = RemoteLabels {
            label: 1,
            hops: vec![([10, 0, 0, 1].into(), 17)],
        };
        assert_eq!(labels.recv_timeout(SOON), Ok((t, Some(l))));
        ask.want(BTreeSet::new());
        assert_eq!(labels.recv_timeout(SOON).unwrap().1, None);
        drop(ask);
        assert!(labels.recv_timeout(SOON).is_err());
        drop(a);
        assert!(wait(1));
        drop(server);
        assert!(wait(0));
        assert!(rb.recv_timeout(SOON).is_err());
        let (_d, rd) = watch(&*c);
        assert!(rd.recv_timeout(SOON).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
