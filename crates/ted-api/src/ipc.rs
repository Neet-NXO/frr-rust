//! The database of a protocol in another process, over a Unix socket.

use crate::{Event, Sink, Ted};
use rib_api::wire::*;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Events that wait for a client before it is disconnected. It may come again and get
/// everything anew.
const MAX_QUEUE: usize = 1 << 12;
const RETRY: Duration = Duration::from_millis(500);

/// The database that is served on `path`. Each watch has a connection of its own.
pub fn remote(path: &Path) -> Arc<dyn Ted> {
    Arc::new(Remote(path.into()))
}

struct Remote(PathBuf);

/// The connection of now, for whoever wants to end it.
#[derive(Default)]
struct Line {
    ended: bool,
    stream: Option<UnixStream>,
}

struct Watch {
    line: Arc<Mutex<Line>>,
    reader: Option<JoinHandle<()>>,
}

impl Ted for Remote {
    fn watch(&self, sink: Sink) -> Box<dyn Send + Sync> {
        let line: Arc<Mutex<Line>> = Arc::default();
        let (l, path) = (line.clone(), self.0.clone());
        let run = move || {
            let mut buf = vec![];
            while !lock(&l).ended {
                if let Ok(s) = dial(&l, &path) {
                    let mut s = BufReader::new(s);
                    while let Ok(Some(e)) = read_message::<Event>(&mut s, &mut buf) {
                        if lock(&l).ended {
                            return;
                        }
                        sink(e);
                    }
                    if !lock(&l).ended {
                        sink(Event::Closed);
                    }
                }
                std::thread::park_timeout(RETRY);
            }
        };
        let reader = std::thread::Builder::new().name("ted".into()).spawn(run).ok();
        Box::new(Watch { line, reader })
    }
}

/// Like `wire::dial`, but it can be ended while it waits.
fn dial(line: &Mutex<Line>, path: &Path) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    {
        let mut l = lock(line);
        if l.ended {
            return Err(io::ErrorKind::Interrupted.into());
        }
        l.stream = Some(s.try_clone()?);
    }
    s.write_all(&[USE])?;
    s.read_exact(&mut [0])?;
    Ok(s)
}

impl Drop for Watch {
    fn drop(&mut self) {
        {
            let mut l = lock(&self.line);
            l.ended = true;
            if let Some(s) = &l.stream {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
        if let Some(t) = self.reader.take() {
            t.thread().unpark();
            // Not from the sink itself.
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

/// Serve a database on `listener` until the result is dropped.
pub fn serve(listener: UnixListener, ted: Arc<dyn Ted>, start: ThreadStart) -> io::Result<Acceptor> {
    let begin = start.clone();
    Acceptor::start("ted-client", listener, start, move |s| drop(session(s, &*ted, &begin)))
}

fn session(mut s: UnixStream, ted: &dyn Ted, start: &ThreadStart) -> io::Result<()> {
    let (tx, rx) = sync_channel::<Event>(MAX_QUEUE);
    let (out, begin, end) = (s.try_clone()?, start.clone(), s.try_clone()?);
    let writer = std::thread::Builder::new().name("ted-client".into()).spawn(move || {
        begin();
        let mut out = BufWriter::new(out);
        let mut buf = vec![];
        while let Ok(e) = rx.recv() {
            buf.clear();
            put_message(&e, &mut buf);
            if out.write_all(&buf).and_then(|_| out.flush()).is_err() {
                break;
            }
            // The first one is large.
            buf.shrink_to(1 << 16);
        }
        let _ = out.get_ref().shutdown(Shutdown::Both);
    })?;
    let sub = ted.watch(Box::new(move |e| {
        if tx.try_send(e).is_err() {
            let _ = end.shutdown(Shutdown::Both);
        }
    }));
    // The client sends nothing; this is its end.
    let _ = s.read(&mut [0]);
    drop(sub);
    let _ = s.shutdown(Shutdown::Both);
    let _ = writer.join();
    Ok(())
}
