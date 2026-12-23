//! LDP-IGP synchronization for IGPs in other processes, over a Unix socket.
//!
//! [`connect`] gives an [`LdpSync`] like the one in LDP's own process. When LDP
//! goes away no events come any more; the state of the interfaces is to be
//! forgotten then, since the next LDP reports all of them again.

use crate::LdpSync;
use rib_api::wire::*;
use std::io::{self, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Events that wait for a client before it is disconnected.
const MAX_QUEUE: usize = 1 << 16;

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

struct Watch {
    s: Option<UnixStream>,
    ended: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl LdpSync for Remote {
    /// Each watch has a connection of its own. If LDP has gone there are no events.
    fn watch(&self, sink: Box<dyn Fn(u32, bool) + Send + Sync>) -> Box<dyn Send + Sync> {
        let first = lock(&self.first).take();
        let ended = Arc::new(AtomicBool::new(false));
        let mut w = Watch {
            s: None,
            ended: ended.clone(),
            reader: None,
        };
        let s = first.map_or_else(|| dial(&self.path, USE), Ok);
        if let Ok((s, input)) = s.and_then(|s| Ok((s.try_clone()?, s))) {
            w.s = Some(s);
            let t = std::thread::Builder::new()
                .name("ldp-sync".into())
                .spawn(move || {
                    let mut input = BufReader::new(input);
                    let mut buf = vec![];
                    while let Ok(Some((ifindex, up))) =
                        read_message::<(u32, bool)>(&mut input, &mut buf)
                    {
                        if ended.load(SeqCst) {
                            break;
                        }
                        sink(ifindex, up);
                    }
                });
            w.reader = t.ok();
        }
        Box::new(w)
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

fn session(mut s: UnixStream, ldp: &dyn LdpSync, start: &ThreadStart) -> io::Result<()> {
    let (tx, rx) = sync_channel::<(u32, bool)>(MAX_QUEUE);
    let (mut out, begin, end) = (s.try_clone()?, start.clone(), s.try_clone()?);
    let writer = std::thread::Builder::new()
        .name("ldp-sync".into())
        .spawn(move || {
            begin();
            let mut buf = vec![];
            while let Ok(e) = rx.recv() {
                buf.clear();
                put_message(&e, &mut buf);
                if out.write_all(&buf).is_err() {
                    break;
                }
            }
            let _ = out.shutdown(Shutdown::Both);
        })?;
    let sub = ldp.watch(Box::new(move |ifindex, up| {
        if tx.try_send((ifindex, up)).is_err() {
            let _ = end.shutdown(Shutdown::Both);
        }
    }));
    // The client sends nothing; this is its end.
    let _ = io::Read::read(&mut s, &mut [0]);
    drop(sub);
    let _ = s.shutdown(Shutdown::Both);
    let _ = writer.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::mpsc::{channel, Receiver};
    use std::time::Duration;

    type Sink = Box<dyn Fn(u32, bool) + Send + Sync>;

    #[derive(Default)]
    struct Fake(Arc<Mutex<(BTreeMap<u32, Sink>, u32)>>);
    struct Sub(u32, Arc<Mutex<(BTreeMap<u32, Sink>, u32)>>);

    impl LdpSync for Fake {
        fn watch(&self, sink: Sink) -> Box<dyn Send + Sync> {
            sink(1, true);
            let mut g = lock(&self.0);
            g.1 += 1;
            let n = g.1;
            g.0.insert(n, sink);
            Box::new(Sub(n, self.0.clone()))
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
            assert_eq!(r.recv_timeout(SOON), Ok((1, true)));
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
