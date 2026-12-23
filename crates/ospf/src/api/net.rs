//! The connections of the OSPF API: the server's side on the protocol's thread, and a
//! client for other programs.

use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::time::Duration;

/// A client that does not read loses its connection when this much waits for it.
const MAX_WAITING: usize = 64 << 20;

struct Writer {
    tx: Sender<Vec<u8>>,
    waiting: Arc<AtomicUsize>,
}

impl Writer {
    /// Ends when dropped, or with the connection.
    fn new(mut s: TcpStream) -> io::Result<Writer> {
        let (tx, rx) = channel::<Vec<u8>>();
        let waiting = Arc::new(AtomicUsize::new(0));
        let left = waiting.clone();
        s.set_nodelay(true)?;
        std::thread::Builder::new().name("ospf-api".into()).spawn(move || {
            for m in rx {
                if s.write_all(&m).is_err() {
                    // The reader notices.
                    left.store(MAX_WAITING, Ordering::Relaxed);
                    break;
                }
                left.fetch_sub(m.len(), Ordering::Relaxed);
            }
        })?;
        Ok(Writer { tx, waiting })
    }

    fn send(&self, m: Vec<u8>) -> bool {
        self.waiting.fetch_add(m.len(), Ordering::Relaxed) + m.len() < MAX_WAITING && self.tx.send(m).is_ok()
    }
}

struct Conn {
    sock: TcpStream,
    buf: Vec<u8>,
    answers: Writer,
    news: Writer,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }
}

/// Both connections of a new client.
pub struct Pair(TcpStream, TcpStream);

pub struct Listener {
    listener: TcpListener,
    conns: BTreeMap<u32, Conn>,
    last: u32,
    pub server: Server,
}

/// What a client did.
pub enum Did {
    Request(u8, u32, Vec<u8>),
    Close,
}

impl Listener {
    pub fn new(at: SocketAddr) -> io::Result<Listener> {
        let listener = TcpListener::bind(at)?;
        listener.set_nonblocking(true)?;
        Ok(Listener { listener, conns: BTreeMap::new(), last: 0, server: Server::default() })
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn fds(&self, out: &mut Vec<RawFd>) {
        out.push(self.listener.as_raw_fd());
        out.extend(self.conns.values().map(|c| c.sock.as_raw_fd()));
    }

    pub fn is_listener(&self, fd: RawFd) -> bool {
        self.listener.as_raw_fd() == fd
    }

    /// Accept one. Connecting back to it can take time, and goes on in a thread.
    pub fn accept(&self, done: impl FnOnce(Pair) + Send + 'static) {
        let Ok((sock, peer)) = self.listener.accept() else { return };
        let Some(port) = peer.port().checked_add(1) else { return };
        let _ = std::thread::Builder::new().name("ospf-api".into()).spawn(move || {
            let back = SocketAddr::new(peer.ip(), port);
            match TcpStream::connect_timeout(&back, Duration::from_secs(5)) {
                Ok(news) => done(Pair(sock, news)),
                Err(e) => module_api::warn!("OSPF API: connecting to {back}: {e}"),
            }
        });
    }

    /// Both connections are there: a new client.
    pub fn open(&mut self, Pair(sock, news): Pair) -> io::Result<()> {
        // Shared with the writer, which wants to block: reads ask not to, one by one.
        sock.set_nonblocking(false)?;
        let c = Conn { buf: vec![], answers: Writer::new(sock.try_clone()?)?, news: Writer::new(news)?, sock };
        self.last += 1;
        self.conns.insert(self.last, c);
        self.server.open(self.last);
        Ok(())
    }

    /// Read what has come on this socket. None: it is not one of ours.
    pub fn read(&mut self, fd: RawFd) -> Option<(u32, Vec<Did>)> {
        let (id, c) = self.conns.iter_mut().find(|(_, c)| c.sock.as_raw_fd() == fd)?;
        let mut b = [0; 16384];
        // SAFETY: the buffer is as long as said.
        let n = unsafe { libc::recv(fd, b.as_mut_ptr().cast(), b.len(), libc::MSG_DONTWAIT) };
        if n < 0 && matches!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
            return Some((*id, vec![]));
        }
        c.buf.extend_from_slice(&b[..n.max(0) as usize]);
        let (mut out, mut at) = (vec![], 0);
        loop {
            match split(&c.buf[at..]) {
                Ok(Some((kind, seq, body, len))) => {
                    out.push(Did::Request(kind, seq, body.to_vec()));
                    at += len;
                }
                Ok(None) => break,
                Err(e) => {
                    module_api::warn!("{e}");
                    out.push(Did::Close);
                    break;
                }
            }
        }
        c.buf.drain(..at);
        if n <= 0 {
            out.push(Did::Close);
        }
        Some((*id, out))
    }

    /// Forget a client's connections.
    pub fn drop_conn(&mut self, id: u32) {
        self.conns.remove(&id);
    }

    /// Send what the server has to say. Returns clients that do not listen.
    pub fn send(&mut self) -> Vec<u32> {
        let mut bad = vec![];
        for m in std::mem::take(&mut self.server.out) {
            let Some(c) = self.conns.get(&m.client) else { continue };
            if !(if m.answer { &c.answers } else { &c.news }).send(m.msg) && !bad.contains(&m.client) {
                bad.push(m.client);
            }
        }
        bad
    }
}

/// What a client of the API hears.
#[derive(Clone, Debug, PartialEq)]
pub enum News {
    Ready { kind: u8, opaque: u8, at: Ipv4Addr },
    Iface { addr: Ipv4Addr, area: Option<Ipv4Addr> },
    Ism { addr: Ipv4Addr, area: Ipv4Addr, state: u8 },
    Nsm { addr: Ipv4Addr, nbr: Ipv4Addr, rid: Ipv4Addr, state: u8 },
    Lsa { gone: bool, addr: Ipv4Addr, area: Ipv4Addr, own: bool, data: Vec<u8> },
    Reachable { add: Vec<Ipv4Addr>, remove: Vec<Ipv4Addr> },
    RouterId(Ipv4Addr),
}

impl News {
    pub fn parse(kind: u8, b: &[u8]) -> Option<News> {
        let mut r = Rd(b);
        fn ip(r: &mut Rd) -> Option<Ipv4Addr> {
            r.u32().map(dotted)
        }
        Some(match kind {
            READY => {
                let (kind, opaque, _) = (r.u8()?, r.u8()?, r.u16()?);
                News::Ready { kind, opaque, at: ip(&mut r)? }
            }
            NEW_IF => News::Iface { addr: ip(&mut r)?, area: Some(ip(&mut r)?) },
            DEL_IF => News::Iface { addr: ip(&mut r)?, area: None },
            ISM_CHANGE => News::Ism { addr: ip(&mut r)?, area: ip(&mut r)?, state: r.u8()? },
            NSM_CHANGE => News::Nsm { addr: ip(&mut r)?, nbr: ip(&mut r)?, rid: ip(&mut r)?, state: r.u8()? },
            LSA_UPDATE | LSA_DELETE => {
                let (addr, area, own) = (ip(&mut r)?, ip(&mut r)?, r.u32()? >> 24 != 0);
                News::Lsa { gone: kind == LSA_DELETE, addr, area, own, data: (r.0.len() >= HDR).then(|| r.0.to_vec())? }
            }
            REACHABLE_CHANGE => {
                let (n, m) = (r.u16()?, r.u16()?);
                let mut list = |n: u16| (0..n).map(|_| ip(&mut r)).collect::<Option<Vec<_>>>();
                News::Reachable { add: list(n)?, remove: list(m)? }
            }
            ROUTER_ID_CHANGE => News::RouterId(ip(&mut r)?),
            _ => return None,
        })
    }
}

/// An error of a client.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The answer of the server.
    Refused(i8),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Refused(e) => f.write_str(error_name(*e)),
        }
    }
}

impl std::error::Error for Error {}

/// A client, of this program or of FRR's ospfd.
pub struct Client {
    sync: TcpStream,
    news: TcpStream,
    seq: u32,
    buf: Vec<u8>,
    queue: VecDeque<News>,
}

fn read_message(s: &mut TcpStream) -> io::Result<(u8, u32, Vec<u8>)> {
    let mut h = [0; HEAD];
    s.read_exact(&mut h)?;
    if h[0] != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown version of the OSPF API"));
    }
    let mut b = vec![0; u16::from_be_bytes([h[2], h[3]]) as usize];
    s.read_exact(&mut b)?;
    Ok((h[1], u32::from_be_bytes([h[4], h[5], h[6], h[7]]), b))
}

/// Connect from a given port.
fn connect_from(port: u16, to: SocketAddrV4) -> io::Result<TcpStream> {
    let addr = |a: SocketAddrV4| libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: a.port().to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(*a.ip()).to_be() },
        sin_zero: [0; 8],
    };
    let check = |r: i32| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) };
    let size = size_of::<libc::sockaddr_in>() as u32;
    // SAFETY: plain system calls, with addresses that outlive them; the descriptor is new.
    unsafe {
        let s = OwnedFd::from_raw_fd(check(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0))?);
        let on = 1i32;
        check(libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const on).cast(), 4))?;
        check(libc::bind(s.as_raw_fd(), (&raw const *&addr(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))).cast(), size))?;
        check(libc::connect(s.as_raw_fd(), (&raw const *&addr(to)).cast(), size))?;
        Ok(s.into())
    }
}

impl Client {
    /// The server connects back to the port after ours: `port`, or any that is free.
    pub fn connect(to: SocketAddrV4, port: Option<u16>) -> io::Result<Client> {
        let mut last = io::Error::from(io::ErrorKind::AddrInUse);
        for _ in 0..if port.is_some() { 1 } else { 20 } {
            let l = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port.map_or(0, |p| p.saturating_add(1))))?;
            let sync = match connect_from(l.local_addr()?.port() - 1, to) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut p = libc::pollfd { fd: l.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one descriptor, as said.
            if unsafe { libc::poll(&mut p, 1, 10_000) } != 1 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let (news, _) = l.accept()?;
            sync.set_nodelay(true)?;
            return Ok(Client { sync, news, seq: 0, buf: vec![], queue: VecDeque::new() });
        }
        Err(last)
    }

    fn request(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        self.seq += 1;
        self.sync.write_all(&message(kind, self.seq, body))?;
        loop {
            let (k, seq, b) = read_message(&mut self.sync)?;
            if k == REPLY && seq == self.seq {
                return match b.first().map(|e| *e as i8) {
                    Some(OK) => Ok(()),
                    e => Err(Error::Refused(e.unwrap_or(ERROR))),
                };
            }
        }
    }

    /// Announce that we will originate opaque LSAs of this type (9, 10 or 11).
    pub fn register(&mut self, kind: u8, opaque: u8) -> Result<(), Error> {
        self.request(REGISTER_TYPE, &[kind, opaque, 0, 0])
    }

    pub fn unregister(&mut self, kind: u8, opaque: u8) -> Result<(), Error> {
        self.request(UNREGISTER_TYPE, &[kind, opaque, 0, 0])
    }

    /// Hear of all changes of these types; a bit for each, the lowest for type 1.
    pub fn watch(&mut self, types: u16) -> Result<(), Error> {
        let t = types.to_be_bytes();
        self.request(REGISTER_EVENT, &[t[0], t[1], 2, 0])
    }

    /// Ask for the whole database. It comes as news.
    pub fn sync_lsdb(&mut self, types: u16) -> Result<(), Error> {
        let t = types.to_be_bytes();
        self.request(SYNC_LSDB, &[t[0], t[1], 2, 0])
    }

    /// The same for the reachable routers, interfaces, neighbors and router id.
    /// The same for the reachable routers, interfaces, neighbors and router id.
    // With some contents: FRR's ospfd dies of requests without.
    pub fn sync_state(&mut self) -> Result<(), Error> {
        [SYNC_REACHABLE, SYNC_ISM, SYNC_NSM, SYNC_ROUTER_ID].into_iter().try_for_each(|k| self.request(k, &[0; 4]))
    }

    /// Originate an opaque LSA, or change it. `addr`: the interface, for type 9; `area`: for type 10.
    pub fn originate(&mut self, addr: Ipv4Addr, area: Ipv4Addr, kind: u8, opaque: u8, id: u32, body: &[u8]) -> Result<(), Error> {
        let k = LsaKey { kind: kind as u16, id: (opaque as u32) << 24 | id & 0xff_ffff, adv: 0 };
        let mut b = [addr.octets(), area.octets()].concat();
        b.put(&build(false, k, 0, 0, 0, body));
        self.request(ORIGINATE, &b)
    }

    /// Withdraw it. `at`: the address of the interface or the area.
    pub fn delete(&mut self, at: Ipv4Addr, kind: u8, opaque: u8, id: u32) -> Result<(), Error> {
        let mut b = at.octets().to_vec();
        b.put(&[kind, opaque, 0, 0]);
        b.p32(id);
        self.request(DELETE, &b)
    }

    /// The next news. None: nothing came for that long.
    pub fn news(&mut self, wait: Duration) -> io::Result<Option<News>> {
        self.news.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        while self.queue.is_empty() {
            let mut b = [0; 16384];
            match self.news.read(&mut b) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&b[..n]),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => return Ok(None),
                Err(e) => return Err(e),
            }
            let mut at = 0;
            while let Some((kind, _, body, n)) = split(&self.buf[at..]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))? {
                self.queue.extend(News::parse(kind, body));
                at += n;
            }
            self.buf.drain(..at);
        }
        Ok(self.queue.pop_front())
    }
}
