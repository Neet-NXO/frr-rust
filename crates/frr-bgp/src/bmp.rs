//! BGP Monitoring Protocol (RFC 7854, RFC 9069): configuration, messages and
//! connections. What is sent, and when, is decided in `engine::monitor`.

use crate::engine::Event;
use crate::wire::nlri::NFAM;
use crate::wire::Notification;
use crossbeam_channel::Sender;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;

pub const PRE: u8 = 1;
pub const POST: u8 = 2;
pub const LOC_RIB: u8 = 4;

/// `bmp targets NAME`: collectors that get the same data.
#[derive(Clone, Debug, PartialEq)]
pub struct Targets {
    pub name: String,
    /// Access lists for connections (IPv4, IPv6), as named in `Policies::prefix_lists`.
    pub acl: [Option<String>; 2],
    /// Milliseconds between statistics.
    pub stats: Option<u32>,
    pub experimental: bool,
    pub mirror: bool,
    /// `PRE`, `POST` and `LOC_RIB` by family.
    pub monitor: [u8; NFAM],
    /// Other instances whose data these collectors get as well.
    pub import: Vec<Option<String>>,
    pub listen: Vec<SocketAddr>,
    pub connect: Vec<Connect>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Connect {
    pub host: String,
    pub port: u16,
    /// Milliseconds.
    pub min_retry: u32,
    pub max_retry: u32,
    pub source: Option<String>,
}

impl Targets {
    pub fn new(name: &str) -> Targets {
        Targets {
            name: name.into(),
            acl: [None, None],
            stats: None,
            experimental: true,
            mirror: false,
            monitor: [0; NFAM],
            import: vec![],
            listen: vec![],
            connect: vec![],
        }
    }
}

// ---- messages ----------------------------------------------------------

pub const ROUTE_MONITORING: u8 = 0;
pub const STATISTICS: u8 = 1;
pub const PEER_DOWN: u8 = 2;
pub const PEER_UP: u8 = 3;
const INITIATION: u8 = 4;
pub const MIRRORING: u8 = 6;

pub const TYPE_GLOBAL: u8 = 0;
pub const TYPE_RD: u8 = 1;
pub const TYPE_LOC_RIB: u8 = 3;

/// Per-peer header without its time stamp.
#[derive(Clone, Copy, Debug)]
pub struct PeerHeader {
    pub typ: u8,
    /// The routes are what is left after policy.
    pub post: bool,
    pub distinguisher: [u8; 8],
    pub addr: Option<IpAddr>,
    pub asn: u32,
    pub id: [u8; 4],
}

/// Append a message. `time`: seconds and microseconds.
pub fn message(out: &mut Vec<u8>, typ: u8, peer: Option<(&PeerHeader, (u32, u32))>, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[3, 0, 0, 0, 0, typ]);
    if let Some((p, (s, us))) = peer {
        let v6 = p.addr.is_some_and(|a| a.is_ipv6());
        out.extend_from_slice(&[p.typ, (v6 as u8) << 7 | (p.post as u8) << 6]);
        out.extend_from_slice(&p.distinguisher);
        push_ip(out, p.addr);
        out.extend_from_slice(&p.asn.to_be_bytes());
        out.extend_from_slice(&p.id);
        out.extend_from_slice(&s.to_be_bytes());
        out.extend_from_slice(&us.to_be_bytes());
    }
    body(out);
    let l = (out.len() - start) as u32;
    out[start + 1..start + 5].copy_from_slice(&l.to_be_bytes());
}

fn push_ip(out: &mut Vec<u8>, a: Option<IpAddr>) {
    match a {
        Some(IpAddr::V6(a)) => out.extend_from_slice(&a.octets()),
        Some(IpAddr::V4(a)) => {
            out.extend_from_slice(&[0; 12]);
            out.extend_from_slice(&a.octets());
        }
        None => out.extend_from_slice(&[0; 16]),
    }
}

pub fn tlv(out: &mut Vec<u8>, typ: u16, v: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(v.len() as u16).to_be_bytes());
    out.extend_from_slice(v);
}

pub fn initiation(hostname: &str) -> Vec<u8> {
    let mut o = vec![];
    message(&mut o, INITIATION, None, |o| {
        tlv(o, 1, concat!("FRRouting (Rust) ", env!("CARGO_PKG_VERSION")).as_bytes());
        tlv(o, 2, hostname.as_bytes());
    });
    o
}

/// Body of Peer Up. `ends`: local and remote address.
pub fn peer_up(out: &mut Vec<u8>, ends: Option<(SocketAddr, SocketAddr)>, sent: &[u8], received: &[u8]) {
    push_ip(out, ends.map(|e| e.0.ip()));
    out.extend_from_slice(&ends.map_or(0, |e| e.0.port()).to_be_bytes());
    out.extend_from_slice(&ends.map_or(0, |e| e.1.port()).to_be_bytes());
    out.extend_from_slice(sent);
    out.extend_from_slice(received);
}

/// Why a session ended, for Peer Down.
pub enum Reason<'a> {
    Sent(&'a Notification),
    Received(&'a Notification),
    /// Closed here without NOTIFICATION.
    Local,
    Remote,
    /// The Loc-RIB of an instance is gone.
    LocRib,
}

pub fn peer_down(out: &mut Vec<u8>, r: Reason) {
    match r {
        Reason::Sent(n) => {
            out.push(1);
            out.extend_from_slice(&n.encode());
        }
        Reason::Local => out.extend_from_slice(&[2, 0, 0]),
        Reason::Received(n) => {
            out.push(3);
            out.extend_from_slice(&n.encode());
        }
        Reason::Remote => out.push(4),
        Reason::LocRib => out.push(6),
    }
}

// ---- connections -------------------------------------------------------

/// Engine side of a connection to a collector. Dropping it closes the connection.
pub struct Pipe {
    pub tx: mpsc::UnboundedSender<Arc<[u8]>>,
    /// Bytes queued and not yet handed to the kernel.
    pub queued: Arc<AtomicUsize>,
    pub sent: Arc<AtomicU64>,
}

impl Pipe {
    pub fn send(&self, d: Arc<[u8]>) {
        self.queued.fetch_add(d.len(), Relaxed);
        let _ = self.tx.send(d);
    }
}

pub enum BmpEvent {
    /// `outgoing`: index in `Targets::connect`.
    Up { run: u32, id: u32, remote: SocketAddr, outgoing: Option<usize>, pipe: Pipe },
    Down { run: u32, id: u32 },
}

/// State of an outgoing connection for `show bmp`.
#[derive(Clone, Default, Debug)]
pub struct Status {
    pub state: &'static str,
    pub error: String,
    pub retry_at: Option<std::time::Instant>,
    pub local: Option<IpAddr>,
}

pub type StatusList = Arc<Mutex<Vec<Status>>>;

static NEXT: AtomicU32 = AtomicU32::new(1);

/// Keep the connections of `t` until dropped.
pub async fn run(run: u32, t: Arc<Targets>, status: StatusList, engine: Sender<Event>) {
    let mut set = tokio::task::JoinSet::new();
    for a in t.listen.iter().copied() {
        set.spawn(listen(run, a, engine.clone()));
    }
    for i in 0..t.connect.len() {
        set.spawn(connect(run, t.clone(), i, status.clone(), engine.clone()));
    }
    while set.join_next().await.is_some() {}
}

async fn listen(run: u32, a: SocketAddr, engine: Sender<Event>) {
    let bind = || {
        let s = if a.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        s.set_reuseaddr(true)?;
        if a.is_ipv6() {
            socket2::SockRef::from(&s).set_only_v6(true)?;
        }
        s.bind(a)?;
        s.listen(16)
    };
    let mut told = false;
    // The address may be configured later.
    let l: TcpListener = loop {
        match bind() {
            Ok(l) => break l,
            Err(e) if !told => {
                module_api::error!("bmp: cannot listen on {a}: {e}");
                told = true;
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    let mut set = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            r = l.accept() => match r {
                Ok((s, from)) => {
                    set.spawn(serve(run, s, from, None, engine.clone()));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            Some(_) = set.join_next() => {}
        }
    }
}

async fn connect(run: u32, t: Arc<Targets>, i: usize, status: StatusList, engine: Sender<Event>) {
    let c = &t.connect[i];
    let set = |f: &dyn Fn(&mut Status)| f(&mut status.lock().unwrap_or_else(|e| e.into_inner())[i]);
    let mut wait = c.min_retry;
    loop {
        set(&|s| (s.state, s.retry_at) = ("Connecting", None));
        match dial(c).await {
            Ok((s, to)) => {
                set(&|x| *x = Status { state: "Up", local: s.local_addr().ok().map(|a| a.ip()), ..Default::default() });
                serve(run, s, to, Some(i), engine.clone()).await;
                wait = c.min_retry;
            }
            Err(e) => {
                set(&|s| s.error = e.to_string());
                wait = (wait + wait / 2).min(c.max_retry);
            }
        }
        let pause = Duration::from_millis(wait as u64);
        set(&|s| (s.state, s.retry_at) = ("RetryWait", Some(std::time::Instant::now() + pause)));
        tokio::time::sleep(pause).await;
    }
}

async fn dial(c: &Connect) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut last = std::io::Error::other("unknown host");
    for a in tokio::net::lookup_host((c.host.as_str(), c.port)).await? {
        let from = match &c.source {
            None => None,
            Some(i) => match crate::session::interface_addr(i, a.is_ipv6()) {
                Some(ip) => Some(ip),
                None => {
                    last = std::io::Error::other(format!("{i} has no address"));
                    continue;
                }
            },
        };
        let r = async {
            let s = if a.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
            if let Some(ip) = from {
                s.bind(SocketAddr::new(ip, 0))?;
            }
            tokio::time::timeout(Duration::from_secs(20), s.connect(a)).await?
        };
        match r.await {
            Ok(s) => return Ok((s, a)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Write what the engine sends until either side ends the connection.
async fn serve(run: u32, s: TcpStream, remote: SocketAddr, outgoing: Option<usize>, engine: Sender<Event>) {
    let id = NEXT.fetch_add(1, Relaxed);
    let _ = s.set_nodelay(true);
    let _ = socket2::SockRef::from(&s).set_keepalive(true);
    let (tx, mut rx) = mpsc::unbounded_channel::<Arc<[u8]>>();
    let (queued, sent) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicU64::new(0)));
    let pipe = Pipe { tx, queued: queued.clone(), sent: sent.clone() };
    if engine.send(Event::Bmp(BmpEvent::Up { run, id, remote, outgoing, pipe })).is_err() {
        return;
    }
    let (mut r, mut w) = s.into_split();
    let write = async {
        while let Some(d) = rx.recv().await {
            if w.write_all(&d).await.is_err() {
                return;
            }
            sent.fetch_add(d.len() as u64, Relaxed);
            let left = queued.fetch_sub(d.len(), Relaxed) - d.len();
            if left < HIGH_WATER / 2 && left + d.len() >= HIGH_WATER / 2 {
                let _ = engine.send(Event::Drained);
            }
        }
    };
    let read = async {
        // Collectors have nothing to say.
        let mut b = [0; 1024];
        while matches!(r.read(&mut b).await, Ok(n) if n > 0) {}
    };
    tokio::select! {
        _ = write => {}
        _ = read => {}
    }
    let _ = engine.send(Event::Bmp(BmpEvent::Down { run, id }));
}

/// Queue length above which a collector gets no more routes for now.
pub const HIGH_WATER: usize = 8 << 20;
