//! Messages between our processes, encoded by postcard, and their connections.
//!
//! Wrong data gives `None` or an error, never a panic.
//!
//! During an upgrade the two ends can be of different versions, as processes are replaced
//! one after the other, first those that offer a service and then their users. The encoding
//! has neither names nor versions. So:
//!
//! - What has been in a release stays as it is: structures get no other fields, variants of
//!   enums keep their fields and places. Whatever is new is a new variant at the end.
//! - A service sends such a new event only to a client that has asked for it with
//!   something new, as an older one would not understand it.
//!
//! [`golden`] compares this in tests with what has been released.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

// ---- messages ----

/// No message is longer.
pub(crate) const MAX_MESSAGE: usize = 1 << 28;

/// Append the encoded value.
pub fn put(v: &impl Serialize, out: &mut Vec<u8>) {
    *out = postcard::to_extend(v, std::mem::take(out)).expect("our types can be encoded");
}

/// `None` if it is not exactly one value.
pub fn get<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
    postcard::take_from_bytes(b).ok().filter(|r| r.1.is_empty()).map(|r| r.0)
}

/// Append a message: its length in four bytes, and the encoded value.
pub fn put_message(v: &impl Serialize, out: &mut Vec<u8>) {
    let at = out.len();
    out.extend([0; 4]);
    put(v, out);
    let n = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

pub fn wrong_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "message not understood")
}

/// The next message. `None`: the other end has closed the connection. `buf` is
/// scratch space, to be used again.
pub fn read_message<T: DeserializeOwned>(r: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<Option<T>> {
    let mut n = [0; 4];
    match r.read_exact(&mut n) {
        // Reset: it has not read all that it was told, for instance as another process has taken
        // its place.
        Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset) => return Ok(None),
        r => r?,
    }
    let n = u32::from_le_bytes(n) as usize;
    if n > MAX_MESSAGE {
        return Err(wrong_data());
    }
    buf.clear();
    if r.take(n as u64).read_to_end(buf)? < n {
        return Ok(None);
    }
    let v = get(buf);
    // One long message should not cost memory for ever.
    if buf.capacity() > 1 << 20 {
        *buf = Vec::new();
    }
    v.map(Some).ok_or_else(wrong_data)
}

// ---- connections ----

/// First byte from a client that only wants to know when the service ends.
pub const WATCH: u8 = 0;
/// First byte from one that is going to use it. The answer is the same byte in
/// both cases.
pub const USE: u8 = 1;
pub(crate) const WELCOME: u8 = 1;

/// Connect to a service, and wait until it has answered.
pub fn dial(path: &Path, purpose: u8) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    s.write_all(&[purpose])?;
    let mut b = [0];
    s.read_exact(&mut b)?;
    if b[0] == WELCOME { Ok(s) } else { Err(wrong_data()) }
}

/// Whether another process is about to offer the services of this one.
static FOLLOWED: AtomicBool = AtomicBool::new(false);

/// From now on, those who [watch](WATCH) a service that ends are told by one byte that another
/// process will offer it in a moment.
pub fn successor_follows() {
    FOLLOWED.store(true, Ordering::Release);
}

pub(crate) fn followed() -> bool {
    FOLLOWED.load(Ordering::Acquire)
}

/// To be called first by each new thread.
pub type ThreadStart = Arc<dyn Fn() + Send + Sync>;

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Accepts connections until dropped, which ends all of them.
///
/// The listening socket may be shared with a process that keeps it for the time
/// between two runs of the service; it is not closed there.
pub struct Acceptor {
    wake: UnixStream,
    thread: Option<JoinHandle<()>>,
}

impl Acceptor {
    /// Run `serve` in a thread of its own for each client, except for watching ones.
    pub fn start(name: &str, listener: UnixListener, start: ThreadStart, serve: impl Fn(UnixStream) + Send + Sync + 'static) -> io::Result<Acceptor> {
        let (wake, woken) = UnixStream::pair()?;
        let serve = Arc::new(serve);
        let name = name.to_string();
        let thread = std::thread::Builder::new().name(name.clone()).spawn(move || {
            start();
            let open: Arc<Mutex<HashMap<u64, UnixStream>>> = Default::default();
            let mut threads: Vec<JoinHandle<()>> = vec![];
            for id in 0.. {
                let mut fds = [sys::watch(&listener, false), sys::watch(&woken, false)];
                sys::poll(&mut fds, None);
                if fds[1].revents != 0 {
                    break;
                }
                if fds[0].revents == 0 {
                    continue;
                }
                let c = listener.accept().and_then(|(s, _)| {
                    s.set_nonblocking(false)?;
                    Ok((s.try_clone()?, s))
                });
                let Ok((other, s)) = c else {
                    // Out of file descriptors, probably.
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                };
                lock(&open).insert(id, other);
                let (serve, start, open) = (serve.clone(), start.clone(), open.clone());
                let t = std::thread::Builder::new().name(name.clone()).spawn(move || {
                    start();
                    welcome(s, &*serve);
                    lock(&open).remove(&id);
                });
                threads.retain(|t| !t.is_finished());
                threads.extend(t);
            }
            for s in lock(&open).values() {
                // First only one half, so that a last word is possible.
                let how = if followed() { Shutdown::Read } else { Shutdown::Both };
                let _ = s.shutdown(how);
            }
            threads.into_iter().for_each(|t| drop(t.join()));
        })?;
        Ok(Acceptor { wake, thread: Some(thread) })
    }
}

fn welcome(mut s: UnixStream, serve: &dyn Fn(UnixStream)) {
    let mut b = [0];
    if s.read_exact(&mut b).is_err() || s.write_all(&[WELCOME]).is_err() {
        return;
    }
    match b[0] {
        USE => serve(s),
        // Until it goes, or we do. The other half is open still.
        WATCH => {
            if s.read(&mut b).is_ok() && followed() {
                let _ = s.write_all(&[1]);
            }
        }
        _ => {}
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        let _ = self.wake.write_all(&[0]);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// For tests: each value is encoded as it was in the last release that is in `file`, which has a
/// line of hexadecimal digits for each. New ones follow at its end; with `GOLDEN=1` in the
/// environment they are written to it.
#[doc(hidden)]
pub fn golden<T: Serialize>(file: &str, all: &[T]) {
    use std::fmt::Write;
    let old = std::fs::read_to_string(file).unwrap_or_default();
    let mut new = String::new();
    for v in all {
        let mut b = vec![];
        put(v, &mut b);
        b.iter().for_each(|b| write!(new, "{b:02x}").expect("a string"));
        new.push('\n');
    }
    for (n, (o, w)) in old.lines().zip(new.lines()).enumerate() {
        assert_eq!(o, w, "{file}: message {} is not encoded as before; see rib-api/src/wire.rs", n + 1);
    }
    assert!(old.lines().count() <= all.len(), "{file}: messages are missing");
    if std::env::var_os("GOLDEN").is_some() {
        std::fs::write(file, new).expect("write");
    } else {
        assert_eq!(old.len(), new.len(), "{file}: run this test with GOLDEN=1 to add the new messages");
    }
}
