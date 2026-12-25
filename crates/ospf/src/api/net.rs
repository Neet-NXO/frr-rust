//! The connections of the OSPF API: the server's side on the protocol's thread, and a
//! client for other programs.

use super::*;
use igp::timer::Ms;
use module_api::handover::{self, Record};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags};
use socket2::{Domain, Socket, Type};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// A client that does not read loses its connection when this much waits for it.
const MAX_WAITING: usize = 64 << 20;

/// How often to try again when a client reads slowly. Longer if it does not read at all.
const RETRY: Ms = 5;
const RETRY_MAX: Ms = 500;

/// One direction of a connection, with what does not fit into it yet.
struct Writer {
    sock: TcpStream,
    waiting: VecDeque<u8>,
}

impl Writer {
    fn new(sock: TcpStream) -> io::Result<Writer> {
        sock.set_nodelay(true)?;
        // The whole database at once.
        let _ = socket2::SockRef::from(&sock).set_send_buffer_size(4 << 20);
        Ok(Writer { sock, waiting: VecDeque::new() })
    }

    /// Returns whether something has been sent. An error if the client has gone, or does not read.
    fn write(&mut self) -> io::Result<bool> {
        let before = self.waiting.len();
        while !self.waiting.is_empty() {
            match rustix::net::send(&self.sock, self.waiting.as_slices().0, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
                Ok(n) => drop(self.waiting.drain(..n)),
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) if self.waiting.len() < MAX_WAITING => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(self.waiting.len() < before)
    }
}

struct Conn {
    /// Requests come here too.
    answers: Writer,
    buf: Vec<u8>,
    news: Writer,
}

/// Both connections of a new client.
pub struct Pair {
    sock: TcpStream,
    news: TcpStream,
    _opening: Arc<()>,
}

pub struct Listener {
    listener: TcpListener,
    conns: BTreeMap<u32, Conn>,
    last: u32,
    pub server: Server,
    /// When to try again to send, and how long that was put off.
    retry: Option<(Ms, Ms)>,
    /// Shared with clients that we are just connecting back to.
    opening: Arc<()>,
}

/// For another process ([`crate::handover`]), with the socket.
#[derive(Serialize, Deserialize)]
struct Head<S> {
    last: u32,
    server: S,
}

/// With both sockets.
#[derive(Serialize, Deserialize)]
struct Handed {
    id: u32,
    /// Part of a request.
    #[serde(with = "handover::bytes")]
    buf: Vec<u8>,
    #[serde(with = "handover::bytes")]
    answers: Vec<u8>,
    #[serde(with = "handover::bytes")]
    news: Vec<u8>,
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
        Ok(Listener::with(listener, 0, Server::default()))
    }

    fn with(listener: TcpListener, last: u32, server: Server) -> Listener {
        Listener { listener, conns: BTreeMap::new(), last, server, retry: None, opening: Arc::default() }
    }

    /// Everything, for another process.
    pub fn export(&self, to: &mut handover::Out) -> io::Result<()> {
        if Arc::strong_count(&self.opening) > 1 {
            return Err(io::Error::other("a client of the OSPF API is just connecting"));
        }
        to.put_with("api", &Head { last: self.last, server: &self.server }, &[self.listener.as_fd()])?;
        for (id, c) in &self.conns {
            let left = |w: &Writer| w.waiting.iter().copied().collect();
            let h = Handed { id: *id, buf: c.buf.clone(), answers: left(&c.answers), news: left(&c.news) };
            to.put_with("api client", &h, &[c.answers.sock.as_fd(), c.news.sock.as_fd()])?;
        }
        Ok(())
    }

    pub fn adopt(mut r: Record) -> io::Result<Listener> {
        let h: Head<Server> = r.get()?;
        Ok(Listener { retry: Some((0, RETRY)), ..Listener::with(r.fd()?.into(), h.last, h.server) })
    }

    pub fn adopt_client(&mut self, r: Record) -> io::Result<()> {
        let h: Handed = r.get()?;
        let [sock, news] = <[_; 2]>::try_from(r.fds).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let w = |s: OwnedFd, b: Vec<u8>| Writer { sock: s.into(), waiting: b.into() };
        self.conns.insert(h.id, Conn { answers: w(sock, h.answers), buf: h.buf, news: w(news, h.news) });
        Ok(())
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn fds(&self, out: &mut Vec<RawFd>) {
        out.push(self.listener.as_raw_fd());
        out.extend(self.conns.values().map(|c| c.answers.sock.as_raw_fd()));
    }

    pub fn is_listener(&self, fd: RawFd) -> bool {
        self.listener.as_raw_fd() == fd
    }

    /// Accept one. Connecting back to it can take time, and goes on in a thread.
    pub fn accept(&self, done: impl FnOnce(Pair) + Send + 'static) {
        let Ok((sock, peer)) = self.listener.accept() else { return };
        let Some(port) = peer.port().checked_add(1) else { return };
        let opening = self.opening.clone();
        let _ = std::thread::Builder::new().name("ospf-api".into()).spawn(move || {
            let back = SocketAddr::new(peer.ip(), port);
            match TcpStream::connect_timeout(&back, Duration::from_secs(5)) {
                Ok(news) => done(Pair { sock, news, _opening: opening }),
                Err(e) => module_api::warn!("OSPF API: connecting to {back}: {e}"),
            }
        });
    }

    /// Both connections are there: a new client.
    pub fn open(&mut self, Pair { sock, news, .. }: Pair) -> io::Result<()> {
        let c = Conn { answers: Writer::new(sock)?, buf: vec![], news: Writer::new(news)? };
        self.last += 1;
        self.conns.insert(self.last, c);
        self.server.open(self.last);
        Ok(())
    }

    /// Read what has come on this socket. None: it is not one of ours.
    pub fn read(&mut self, fd: RawFd) -> Option<(u32, Vec<Did>)> {
        let (id, c) = self.conns.iter_mut().find(|(_, c)| c.answers.sock.as_raw_fd() == fd)?;
        let mut b = [0; 16384];
        let n = match rustix::net::recv(&c.answers.sock, &mut b[..], RecvFlags::DONTWAIT) {
            Err(Errno::AGAIN | Errno::INTR) => return Some((*id, vec![])),
            Err(_) => 0,
            Ok((n, _)) => n,
        };
        c.buf.extend_from_slice(&b[..n]);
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
        if n == 0 {
            out.push(Did::Close);
        }
        Some((*id, out))
    }

    /// Forget a client's connections.
    pub fn drop_conn(&mut self, id: u32) {
        self.conns.remove(&id);
    }

    /// Send what the server has to say. Returns clients that do not listen.
    pub fn send(&mut self, now: Ms) -> Vec<u32> {
        let again = self.retry.filter(|r| r.0 <= now);
        if self.server.out.is_empty() && again.is_none() {
            return vec![];
        }
        for m in std::mem::take(&mut self.server.out) {
            let Some(c) = self.conns.get_mut(&m.client) else { continue };
            (if m.answer { &mut c.answers } else { &mut c.news }).waiting.extend(m.msg);
        }
        let (mut bad, mut some, mut left) = (vec![], false, false);
        for (id, c) in &mut self.conns {
            for w in [&mut c.answers, &mut c.news] {
                match w.write() {
                    Ok(sent) => some |= sent,
                    Err(_) if bad.last() == Some(id) => {}
                    Err(_) => bad.push(*id),
                }
                left |= !w.waiting.is_empty();
            }
        }
        let wait = again.filter(|_| !some).map_or(RETRY, |r| (r.1 * 2).min(RETRY_MAX));
        self.retry = left.then_some((now + wait, wait));
        bad
    }

    /// When to call [`Listener::send`] again.
    pub fn deadline(&self) -> Option<Ms> {
        self.retry.map(|r| r.0)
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
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.set_reuse_address(true)?;
    s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    s.connect(&to.into())?;
    Ok(s.into())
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
            if sys::poll(&mut [sys::watch(&l, false)], Some(std::time::Duration::from_secs(10))) != 1 {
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
