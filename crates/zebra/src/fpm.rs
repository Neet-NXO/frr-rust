//! Export of the forwarding table over TCP in the Forwarding Plane Manager
//! protocol: the netlink messages as they are for the kernel, each behind a
//! four byte header. Routes refer to next hop groups, which are sent as well.
//!
//! A new connection first gets what the kernel has, then all changes.

use crate::nl::{self, MsgBuf, Msgs, NlSock};
use crate::server::ThreadStart;
use crate::rib::{is_our_rtprot, KERNEL_METRIC, RTPROT_ZEBRA};
use crate::server::SID_METRIC;
use std::io::{self, BufWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod inline;
use inline::Translator;

pub const PORT: u16 = 2620;

/// What the receiver does not know.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Without {
    pub groups: bool,
    /// Of routes; next hop groups are always replaced.
    pub replace: bool,
}
/// Give up on a receiver that is this far behind, and start over.
const MAX_WAITING: usize = 256 << 20;
const RETRY: Duration = Duration::from_secs(3);

/// Where writers find the present export, if any.
#[derive(Clone, Default)]
pub struct Tap(Arc<Mutex<Option<Arc<Feed>>>>, Arc<AtomicBool>);

impl Tap {
    fn set(&self, f: Option<Arc<Feed>>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = f;
    }
    pub fn active(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }
    /// Take over messages that the kernel has got.
    pub fn push(&self, m: Vec<u8>) {
        if let Some(f) = &*self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            f.push(m);
        }
    }
    /// Do routes in the kernel carry their next hops, see [`crate::inline`]?
    pub fn set_inline(&self, on: bool) {
        self.1.store(on, Relaxed);
    }
    fn inline(&self) -> bool {
        self.1.load(Relaxed)
    }
}

/// From the threads that write to the kernel to the exporting one.
#[derive(Default)]
pub struct Feed {
    /// Connected, unless `None`.
    link: Mutex<Option<Link>>,
    waiting: AtomicUsize,
    stop: AtomicBool,
    pub messages: AtomicU64,
    pub connects: AtomicU64,
}

struct Link {
    tx: Sender<Vec<u8>>,
    /// To interrupt whatever is going on there.
    stream: TcpStream,
}

impl Feed {
    fn link(&self) -> std::sync::MutexGuard<'_, Option<Link>> {
        self.link.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn push(&self, m: Vec<u8>) {
        let mut l = self.link();
        let Some(k) = &*l else { return };
        if self.waiting.fetch_add(m.len(), Relaxed) > MAX_WAITING {
            let _ = k.stream.shutdown(Shutdown::Both);
            *l = None;
            return;
        }
        let _ = k.tx.send(m);
    }
    pub fn connected(&self) -> bool {
        self.link().is_some()
    }
}

/// Exports until dropped.
pub struct Export {
    pub to: SocketAddr,
    pub without: Without,
    pub feed: Arc<Feed>,
    tap: Tap,
}

impl Export {
    pub fn start(to: SocketAddr, without: Without, tap: Tap, on_start: ThreadStart) -> io::Result<Export> {
        let feed = Arc::new(Feed::default());
        let (f, t) = (feed.clone(), tap.clone());
        std::thread::Builder::new().name("fpm".into()).spawn(move || {
            (on_start.0)();
            let mut last = String::new();
            while !f.stop.load(Relaxed) {
                let e = session(to, without, &f, &t).err().map_or(String::new(), |e| e.to_string());
                *f.link() = None;
                if !e.is_empty() && e != last && !f.stop.load(Relaxed) {
                    crate::log!("FPM {to}: {e}");
                }
                last = e;
                std::thread::park_timeout(RETRY);
            }
        })?;
        tap.set(Some(feed.clone()));
        Ok(Export { to, without, feed, tap })
    }
}

impl Drop for Export {
    /// Does not wait for the thread, which ends soon.
    fn drop(&mut self) {
        self.tap.set(None);
        self.feed.stop.store(true, Relaxed);
        if let Some(l) = self.feed.link().take() {
            let _ = l.stream.shutdown(Shutdown::Both);
        }
    }
}

fn frame(out: &mut impl Write, m: &[u8]) -> io::Result<()> {
    // Version 1, type 1 (netlink), length with this header in network order.
    let len = (m.len() + 4) as u16;
    out.write_all(&[1, 1, (len >> 8) as u8, len as u8])?;
    out.write_all(m)
}

fn session(to: SocketAddr, without: Without, feed: &Feed, tap: &Tap) -> io::Result<()> {
    let s = TcpStream::connect_timeout(&to, Duration::from_secs(2))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_millis(1)))?;
    let mut back = s.try_clone()?;
    let (tx, rx) = channel();
    {
        let mut l = feed.link();
        if feed.stop.load(Relaxed) {
            return Ok(());
        }
        // Changes from here on are queued behind the dump, so nothing is missed.
        feed.waiting.store(0, Relaxed);
        *l = Some(Link { tx, stream: s.try_clone()? });
    }
    feed.connects.fetch_add(1, Relaxed);
    crate::log!("FPM: connected to {to}");
    let mut out = BufWriter::with_capacity(1 << 16, s);
    let mut form = Translator::new(without);
    dump(&mut out, &mut form, feed, tap.inline())?;
    out.flush()?;
    changes(&mut out, &mut form, &rx, &mut back, feed)
}

/// Everything of ours that the kernel has.
fn dump(out: &mut impl Write, form: &mut Translator, feed: &Feed, inline: bool) -> io::Result<()> {
    let mut nl = NlSock::open(&[], 1 << 20)?;
    let mut result = Ok(());
    let mut send = |ty: u16, body: &[u8]| {
        let mut m = MsgBuf::new();
        m.begin(ty, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, 0, body);
        m.end();
        for m in form.translate(ty, body, &m.buf) {
            if result.is_ok() {
                result = frame(out, &m);
                feed.messages.fetch_add(1, Relaxed);
            }
        }
    };
    // Single next hops have to come before the groups they are in.
    let objects = crate::inline::Caps::find(&mut nl).objects;
    for groups in [false, true].into_iter().filter(|_| objects) {
        nl.dump(nl::RTM_GETNEXTHOP, &nl::nhmsg(0, 0, 0), |_| {}, |m| {
            let group = nl::Attrs::after(m.body, 8).any(|a| a.0 == nl::NHA_GROUP);
            if m.body.get(2) == Some(&RTPROT_ZEBRA) && group == groups {
                send(nl::RTM_NEWNEXTHOP, m.body);
            }
        })?;
    }
    for f in [libc::AF_INET as u8, libc::AF_INET6 as u8, nl::AF_MPLS] {
        if f == libc::AF_INET6 as u8 && inline {
            crate::inline::whole6(&mut nl, |b| send(libc::RTM_NEWROUTE, b));
            continue;
        }
        let mut b = [0; 12];
        b[0] = f;
        let r = nl.dump(libc::RTM_GETROUTE, &b, |_| {}, |m| {
            let metric = nl::Attrs::after(m.body, 12).find(|a| a.0 == libc::RTA_PRIORITY).map_or(0, |a| nl::rd32(a.1, 0));
            // Without IPv6 or MPLS the kernel gives IPv4 routes once more.
            if m.body.len() >= 12 && m.body[0] == f && is_our_rtprot(m.body[5]) && (f == nl::AF_MPLS || metric == KERNEL_METRIC || metric == SID_METRIC) {
                send(libc::RTM_NEWROUTE, m.body);
            }
        });
        // A kernel without IPv6 or MPLS.
        if f == libc::AF_INET as u8 {
            r?;
        }
    }
    // MAC addresses and neighbors from EVPN.
    for f in [libc::AF_BRIDGE as u8, libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let mut b = [0; 12];
        b[0] = f;
        let _ = nl.dump(libc::RTM_GETNEIGH, &b, |_| {}, |m| {
            if m.body.get(10).is_some_and(|flags| flags & nl::NTF_EXT_LEARNED != 0) {
                send(libc::RTM_NEWNEIGH, m.body);
            }
        });
    }
    result
}

fn changes(out: &mut BufWriter<TcpStream>, form: &mut Translator, rx: &Receiver<Vec<u8>>, back: &mut TcpStream, feed: &Feed) -> io::Result<()> {
    let mut buf = [0; 4096];
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(b) => {
                feed.waiting.fetch_sub(b.len(), Relaxed);
                let mut rest = b.as_slice();
                while let Some(m) = Msgs(rest).next() {
                    let len = m.body.len() + 16;
                    for m in form.translate(m.ty, m.body, &rest[..len]) {
                        frame(out, &m)?;
                        feed.messages.fetch_add(1, Relaxed);
                    }
                    rest = &rest[((len + 3) & !3).min(rest.len())..];
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                out.flush()?;
                // Answers are of no interest, but tell whether anybody is there.
                match back.read(&mut buf) {
                    Ok(0) => return Err(io::Error::other("closed by the receiver")),
                    Err(e) if !matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(e),
                    _ => {}
                }
            }
            Err(RecvTimeoutError::Disconnected) => return Err(io::Error::other("the receiver is too slow")),
        }
    }
}
