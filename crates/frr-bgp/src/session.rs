//! BGP sessions: TCP transport, the finite state machine, reading and
//! writing. One task per neighbour drives connection setup; an established
//! session adds a reader and a writer task.

use crate::debug::{self, dbg_peer};
use crate::config::PeerConf;
use crate::engine::{Ctl, Down, Event, OrfOp, Out, Outbox, SessionConf, Stats, HIGH_WATER};
use crate::policy::PrefixRule;
use crate::scope;
use crate::wire::attr::ParseCtx;
use crate::wire::nlri::{Family, Prefix};
use crate::wire::open::{negotiate, GrCap, Negotiated, Open};
use crate::wire::update::{self, Batch, Run};
use crate::wire::{self, Notification, Rd, HEADER_LEN};
use crossbeam_channel::Sender;
use module_api::kernel::vrfs_are_new;
use socket2::{Domain, Socket, Type};
use sys::{setopt, Addr};
use zerocopy::{Immutable, IntoBytes};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Semaphore};

/// Session states for display, stored in `Stats::state`.
pub const STATES: [&str; 6] = ["Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"];

static EPOCH: AtomicU32 = AtomicU32::new(1);

enum Cmd {
    /// For the next session.
    Conf(Box<(PeerConf, SessionConf)>),
    Incoming(TcpStream),
    Stop(Notification),
}

struct Entry {
    peer: u16,
    vrf: Option<String>,
    addr: IpAddr,
    password: Option<String>,
    tx: mpsc::UnboundedSender<Cmd>,
}

struct Accepted {
    vrf: Option<String>,
    from: SocketAddr,
    s: TcpStream,
    asked: bool,
}

/// Listening sockets of one VRF.
struct Listener {
    fds: Vec<Arc<TcpListener>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Listener {
    fn set_key(&self, addr: IpAddr, key: Option<&str>) {
        for fd in &self.fds {
            // An IPv4 key does not fit the IPv6 socket and the other way round.
            if fd.local_addr().is_ok_and(|a| a.is_ipv4() == addr.is_ipv4()) {
                if let (Err(e), true) = (set_md5(&**fd, addr, key), key.is_some()) {
                    module_api::error!("{addr}: TCP MD5: {e}");
                }
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        let fds: Vec<i32> = self.fds.iter().map(|s| s.as_raw_fd()).collect();
        LISTENING.lock().unwrap_or_else(|e| e.into_inner()).retain(|l| !fds.contains(&l.1));
    }
}

#[derive(Clone)]
pub struct Options {
    /// Port for incoming connections; 0 = do not listen.
    pub port: u16,
    pub listen: Vec<IpAddr>,
}

impl Default for Options {
    fn default() -> Self {
        Options { port: 179, listen: vec![Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()] }
    }
}

/// Listening sockets: VRF, descriptor, address.
static LISTENING: std::sync::Mutex<Vec<(Option<String>, i32, SocketAddr)>> = std::sync::Mutex::new(vec![]);

pub fn listening() -> Vec<(Option<String>, i32, SocketAddr)> {
    LISTENING.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Execute the engine's session requests until it goes away.
pub async fn supervise(mut ctl: mpsc::UnboundedReceiver<Ctl>, engine: Sender<Event>, opt: Options) {
    let mut peers: HashMap<u16, Entry> = HashMap::new();
    let mut listeners: HashMap<Option<String>, Listener> = HashMap::new();
    let mut default = false;
    let mut rpki: HashMap<Option<String>, tokio::task::JoinSet<()>> = HashMap::new();
    let mut bmp: HashMap<u32, tokio::task::JoinSet<()>> = HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<Accepted>();
    loop {
        tokio::select! {
            biased;
            c = ctl.recv() => match c {
                None => break,
                Some(Ctl::Start { peer, conf, sess, stats }) => {
                    // Incoming SYNs are checked against the listener's keys.
                    let old = peers.get(&peer).is_some_and(|e| e.password.is_some());
                    for v in [&sess.vrf, &None].into_iter().take(if beside(&sess.vrf, conf.addr) { 2 } else { 1 }) {
                        if let Some(l) = listeners.get(v).filter(|_| conf.password.is_some() || old) {
                            l.set_key(conf.addr, conf.password.as_deref());
                        }
                    }
                    let (tx, rx) = mpsc::unbounded_channel();
                    peers.insert(peer, Entry { peer, vrf: sess.vrf.clone(), addr: conf.addr, password: conf.password.clone(), tx });
                    let p = Task { peer, conf: *conf, sess: *sess, stats, engine: engine.clone(), other_as: AtomicBool::new(false), next: Default::default() };
                    tasks.spawn(p.run(rx));
                }
                Some(Ctl::Listen { vrf, on }) => {
                    if vrf.is_none() {
                        if on && !default {
                            listeners.remove(&None);
                        }
                        default = on;
                    }
                    // A VRF device can come back under a new index.
                    if !on || vrf.is_some() {
                        listeners.remove(&vrf);
                    }
                    if on && opt.port != 0 && !listeners.contains_key(&vrf) {
                        match listen(&vrf, &opt, &acc_tx) {
                            Ok(l) => {
                                for e in peers.values().filter(|e| (e.vrf == vrf || vrf.is_none() && beside(&e.vrf, e.addr)) && e.password.is_some()) {
                                    l.set_key(e.addr, e.password.as_deref());
                                }
                                listeners.insert(vrf, l);
                            }
                            Err(e) => module_api::error!("cannot listen on port {}: {e}", opt.port),
                        }
                    }
                    if vrfs_are_new() {
                        // See `beside`.
                        let vrfs = listeners.keys().any(Option::is_some);
                        if !default && !vrfs {
                            listeners.remove(&None);
                        } else if let (false, std::collections::hash_map::Entry::Vacant(v)) = (default, listeners.entry(None)) {
                            let six = Options { listen: opt.listen.iter().copied().filter(IpAddr::is_ipv6).collect(), ..opt.clone() };
                            if let (false, Ok(l)) = (six.listen.is_empty() || opt.port == 0, listen(&None, &six, &acc_tx)) {
                                for e in peers.values().filter(|e| beside(&e.vrf, e.addr) && e.password.is_some()) {
                                    l.set_key(e.addr, e.password.as_deref());
                                }
                                v.insert(l);
                            }
                        }
                    }
                }
                Some(Ctl::Rpki { run, conf }) => {
                    // Dropping the old set ends its tasks.
                    let mut set = tokio::task::JoinSet::new();
                    for server in 0..conf.caches.len() {
                        let (tx, vrf) = (engine.clone(), conf.vrf.clone());
                        let emit = move |what| tx.send(Event::Rpki(crate::rpki::Update { vrf: vrf.clone(), run, server, what })).is_ok();
                        set.spawn(crate::rpki::client(conf.clone(), server, emit));
                    }
                    rpki.insert(conf.vrf, set);
                }
                Some(Ctl::Bmp { run, conf }) => {
                    bmp.remove(&run);
                    if let Some((t, status)) = conf {
                        let mut set = tokio::task::JoinSet::new();
                        set.spawn(crate::bmp::run(run, t, status, engine.clone()));
                        bmp.insert(run, set);
                    }
                }
                Some(Ctl::Update { peer, conf }) => {
                    if let Some(e) = peers.get(&peer) {
                        let _ = e.tx.send(Cmd::Conf(conf));
                    }
                }
                Some(Ctl::Stop { peer, why, .. }) => {
                    if let Some(e) = peers.remove(&peer) {
                        if let (Some(l), true) = (listeners.get(&e.vrf), e.password.is_some()) {
                            l.set_key(e.addr, None);
                        }
                        let _ = e.tx.send(Cmd::Stop(why));
                    }
                }
            },
            Some(_) = tasks.join_next() => {}
            Some(a) = acc_rx.recv() => {
                let ip = scope::from_socket(a.from);
                let also = |e: &&Entry| e.addr == ip && beside(&e.vrf, ip);
                match peers.values().find(|e| e.addr == ip && e.vrf == a.vrf).or_else(|| peers.values().find(also)) {
                    Some(e) => { let _ = (e.peer, e.tx.send(Cmd::Incoming(a.s))); }
                    None if a.asked => {}
                    None => {
                        // Maybe a dynamic neighbour: the engine decides.
                        let (reply, rx) = oneshot::channel();
                        let _ = engine.send(Event::Dynamic { inst: a.vrf.clone(), addr: ip, reply });
                        let back = acc_tx.clone();
                        tokio::spawn(async move {
                            if rx.await == Ok(true) {
                                let _ = back.send(Accepted { asked: true, ..a });
                            } else {
                                let mut s = a.s;
                                let _ = s.write_all(&Notification::cease(5, "").encode()).await;
                            }
                        });
                    }
                }
            }
        }
    }
    // Let the sessions say goodbye.
    drop(peers);
    let _ = tokio::time::timeout(Duration::from_secs(3), async { while tasks.join_next().await.is_some() {} }).await;
}

/// Older kernels do not see that a link-local address belongs to a VRF: what comes for this
/// neighbor arrives at a socket for no VRF. The address comes with its interface, so that
/// there is only one.
fn beside(vrf: &Option<String>, addr: IpAddr) -> bool {
    vrf.is_some() && scope::is_link_local(addr) && vrfs_are_new()
}

fn listen(vrf: &Option<String>, opt: &Options, tx: &mpsc::UnboundedSender<Accepted>) -> io::Result<Listener> {
    let mut l = Listener { fds: vec![], tasks: vec![] };
    let mut err = None;
    for a in &opt.listen {
        let r = (|| {
            let s = Socket::new(Domain::for_address(SocketAddr::new(*a, 0)), Type::STREAM.nonblocking().cloexec(), None)?;
            s.set_reuse_address(true)?;
            if a.is_ipv6() {
                s.set_only_v6(true)?;
            }
            if let Some(v) = vrf {
                s.bind_device(Some(v.as_bytes()))?;
            }
            let _ = if a.is_ipv6() { s.set_tclass_v6(0xc0) } else { s.set_tos_v4(0xc0) };
            // SYN-ACKs must pass the neighbour's TTL security check.
            let _ = if a.is_ipv6() { s.set_unicast_hops_v6(255) } else { s.set_ttl_v4(255) };
            if vrfs_are_new() {
                sys::bind_beside(&s, &SocketAddr::new(*a, opt.port).into())?;
            } else {
                s.bind(&SocketAddr::new(*a, opt.port).into())?;
            }
            s.listen(128)?;
            TcpListener::from_std(s.into())
        })();
        match r {
            Ok(s) => {
                if let Ok(a) = s.local_addr() {
                    LISTENING.lock().unwrap_or_else(|e| e.into_inner()).push((vrf.clone(), s.as_raw_fd(), a));
                }
                let s = Arc::new(s);
                l.fds.push(s.clone());
                let (tx, vrf) = (tx.clone(), vrf.clone());
                l.tasks.push(tokio::spawn(async move {
                    loop {
                        match s.accept().await {
                            Ok((c, from)) => {
                                let _ = tx.send(Accepted { vrf: vrf.clone(), from, s: c, asked: false });
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                        }
                    }
                }));
            }
            Err(e) => err = Some(e),
        }
    }
    match (l.fds.is_empty(), err) {
        (true, Some(e)) => Err(e),
        _ => Ok(l),
    }
}

/// `struct tcp_md5sig` from linux/tcp.h.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Md5Sig {
    addr: [u8; 128],
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: i32,
    key: [u8; 80],
}

fn set_md5(fd: &impl AsRawFd, peer: IpAddr, key: Option<&str>) -> io::Result<()> {
    let k = key.unwrap_or("").as_bytes();
    let mut m = Md5Sig { addr: Addr::from(scope::to_socket(peer, 0)).storage(), flags: 0, prefixlen: 0, keylen: k.len() as u16, ifindex: 0, key: [0; 80] };
    let Some(room) = m.key.get_mut(..k.len()) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "password longer than 80 octets"));
    };
    room.copy_from_slice(k);
    setopt(fd, libc::IPPROTO_TCP, libc::TCP_MD5SIG, &m)
}

struct Task {
    peer: u16,
    conf: PeerConf,
    sess: SessionConf,
    stats: Arc<Stats>,
    engine: Sender<Event>,
    /// `local-as ... dual-as`: use the other AS number for the next OPEN.
    other_as: AtomicBool,
    /// Changed configuration for the next session.
    next: Mutex<Option<Box<(PeerConf, SessionConf)>>>,
}

/// A connection whose OPENs have been exchanged.
struct Half {
    s: TcpStream,
    neg: Negotiated,
    outgoing: bool,
    /// KEEPALIVEs have been exchanged as well.
    confirmed: bool,
}

enum End {
    Stopped,
    Down,
    Replaced(Half),
}

type Fut<'a> = Pin<Box<dyn Future<Output = Result<Half, String>> + Send + 'a>>;

/// The OPEN message for a neighbour.
pub fn open_message(c: &PeerConf, sess: &SessionConf) -> Open {
    let families = c.families();
    let addpath = families
        .iter()
        .filter_map(|f| {
            let a = c.af[*f as usize].as_ref()?;
            let (r, t) = (!a.no_addpath_rx, a.addpath_tx != Default::default());
            (r || t).then_some((*f, r, t))
        })
        .collect();
    let orf = families
        .iter()
        .filter_map(|f| {
            let a = c.af[*f as usize].as_ref()?;
            (a.orf_recv || a.orf_send).then_some((*f, a.orf_recv, a.orf_send))
        })
        .collect();
    Open {
        asn: sess.local_as,
        hold: c.hold,
        router_id: sess.router_id,
        as4: !c.dont_negotiate,
        refresh: !c.dont_negotiate,
        enhanced_refresh: !c.dont_negotiate,
        ext_msg: !c.no_ext_msg && !c.dont_negotiate,
        addpath: if c.dont_negotiate { vec![] } else { addpath },
        // Nobody is to send what the kernel could not use.
        enhe: if (c.ext_nexthop || c.addr.is_ipv6() && c.interface.is_some()) && !module_api::kernel::lacks(module_api::kernel::Feature::ViaV6) {
            families.iter().copied().filter(|f| matches!(f, Family::V4Unicast | Family::V4Vpn | Family::V4Labeled)).collect()
        } else {
            vec![]
        },
        gr: sess.gr.then(|| GrCap {
            restarting: sess.gr_restarting,
            notification: sess.gr_notification,
            time: sess.gr_time,
            // Who only helps names no families.
            families: families.iter().filter(|_| sess.gr_restarter).map(|f| (*f, sess.gr_forwarding)).collect(),
        }),
        // Also with a time of 0: whoever announces this gets the stale routes of others.
        llgr: if sess.gr {
            families.iter().map(|f| (*f, sess.gr_forwarding, sess.llgr_time)).collect()
        } else {
            vec![]
        },
        role: c.role.filter(|_| sess.ebgp),
        hostname: Some(sess.hostname.clone()).filter(|h| !h.is_empty() && !c.no_fqdn),
        domainname: sess.domainname.clone(),
        orf,
        link_local: c.cap_link_local,
        dynamic: c.cap_dynamic,
        version: c.cap_version.map(|old| (concat!("frr-rust/", env!("CARGO_PKG_VERSION")).to_string(), old)),
        paths_limit: families.iter().map(|f| (*f, c.af[*f as usize].as_ref().map_or(0, |a| a.addpath_limit))).collect(),
        ext_params: c.ext_opt_params,
        bare: c.dont_negotiate,
        families,
        codes: vec![],
    }
}

impl Task {
    fn name(&self) -> String {
        match &self.conf.interface {
            Some(i) if self.conf.unnumbered => i.clone(),
            _ => scope::bare(self.conf.addr).to_string(),
        }
    }

    fn state(&self, s: u32) {
        let old = self.stats.state.swap(s, Relaxed);
        if old != s {
            let name = |i: u32| STATES[(i as usize).min(STATES.len() - 1)];
            dbg_peer!(debug::EVENTS, self.name(), "{} went from {} to {}", self.name(), name(old), name(s));
        }
    }

    fn set_next(&self, c: Box<(PeerConf, SessionConf)>) {
        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
    }

    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Cmd>) {
        let mut pending: Option<Half> = None;
        let mut first = true;
        loop {
            if let Some(c) = self.next.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
                (self.conf, self.sess) = *c;
            }
            let h = match self.establish(&mut rx, pending.take(), first).await {
                Some(h) => h,
                None if self.next.get_mut().unwrap_or_else(|e| e.into_inner()).is_some() => continue,
                None => break,
            };
            first = false;
            match self.established(h, &mut rx).await {
                End::Stopped => break,
                End::Down => {}
                End::Replaced(s) => pending = Some(s),
            }
            self.state(0);
        }
        self.state(0);
    }

    /// Get to the point where KEEPALIVEs have been exchanged. `None` = stop.
    async fn establish(&self, rx: &mut mpsc::UnboundedReceiver<Cmd>, first_in: Option<Half>, now: bool) -> Option<Half> {
        let connected = AtomicBool::new(false);
        if let Some(h) = first_in {
            if h.confirmed {
                return Some(h);
            }
            self.state(4);
            match self.confirm(h, rx).await {
                Ok(h) => return Some(h),
                Err(true) => return None,
                Err(false) => {}
            }
        }
        let mut inc: Option<Fut> = None;
        let mut out: Option<Fut> = None;
        // The connection that lost collision detection, kept until the other
        // one is usable.
        let mut spare: Option<Half> = None;
        let retry = Duration::from_secs(self.conf.connect_retry.max(1) as u64);
        let delay = if now { Duration::ZERO } else { Duration::from_secs(1).min(retry) };
        let timer = tokio::time::sleep(delay);
        tokio::pin!(timer);
        self.state(if self.conf.passive { 2 } else { 1 });
        loop {
            let half: Result<Half, String> = tokio::select! {
                c = rx.recv() => match c {
                    None => return None,
                    Some(Cmd::Stop(_)) => return None,
                    // Begin again with it.
                    Some(Cmd::Conf(c)) => {
                        self.set_next(c);
                        return None;
                    }
                    Some(Cmd::Incoming(s)) => {
                        inc = Some(Box::pin(self.handshake(s, false)));
                        continue;
                    }
                },
                r = async { out.as_mut().unwrap().await }, if out.is_some() => {
                    out = None;
                    connected.store(false, Relaxed);
                    r
                }
                r = async { inc.as_mut().unwrap().await }, if inc.is_some() => {
                    inc = None;
                    r
                }
                _ = &mut timer => {
                    timer.as_mut().reset(tokio::time::Instant::now() + retry);
                    if let Some(h) = spare.take() {
                        Ok(h)
                    } else {
                        if out.is_none() && inc.is_none() && !self.conf.passive {
                            self.state(1);
                            connected.store(false, Relaxed);
                            out = Some(Box::pin(self.dial(&connected)));
                        }
                        continue;
                    }
                }
            };
            let h = match (half, spare.take()) {
                (Ok(h), None) => h,
                (Ok(h), Some(s)) => {
                    // Both connections are complete: keep the preferred one.
                    let (keep, drop) = if self.preferred(&h) { (h, s) } else { (s, h) };
                    close(drop.s, Notification::cease(7, "")).await;
                    keep
                }
                (Err(_), Some(s)) => s,
                (Err(_), None) => {
                    if out.is_none() && inc.is_none() {
                        self.state(2);
                    }
                    continue;
                }
            };
            let rival = inc.is_some() || out.is_some() && connected.load(Relaxed);
            if rival && !self.preferred(&h) {
                spare = Some(h);
                timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(5));
                continue;
            }
            // Whatever is still being set up is not needed any more.
            (inc, out) = (None, None);
            self.state(4);
            match self.confirm(h, rx).await {
                Ok(h) => return Some(h),
                Err(true) => return None,
                Err(false) => {
                    self.state(2);
                    timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(1));
                }
            }
        }
    }

    /// RFC 4271 6.8: the connection opened by the side with the higher id wins.
    fn preferred(&self, h: &Half) -> bool {
        let me = (self.sess.router_id, self.sess.local_as);
        let them = (h.neg.remote_id, h.neg.remote_as);
        (me > them) == h.outgoing
    }

    async fn confirm(&self, mut h: Half, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> Result<Half, bool> {
        if h.s.write_all(&wire::keepalive()).await.is_err() {
            return Err(false);
        }
        self.stats.sent(wire::MSG_KEEPALIVE, 1);
        let limit = Duration::from_secs(if h.neg.hold == 0 { 240 } else { h.neg.hold as u64 });
        let r = loop {
            tokio::select! {
                m = tokio::time::timeout(limit, read_msg(&mut h.s, wire::MAX_MSG)) => break m,
                c = rx.recv() => match c {
                    Some(Cmd::Incoming(s)) => drop(s),
                    Some(Cmd::Conf(c)) => {
                        self.set_next(c);
                        close(h.s, Notification::cease(6, "")).await;
                        return Err(true);
                    }
                    Some(Cmd::Stop(n)) => {
                        close(h.s, n).await;
                        return Err(true);
                    }
                    None => return Err(true),
                },
            }
        };
        match r {
            Ok(Ok(m)) if m[18] == wire::MSG_KEEPALIVE => {
                self.stats.received(wire::MSG_KEEPALIVE);
                Ok(h)
            }
            Ok(Ok(m)) if m[18] == wire::MSG_NOTIFICATION => {
                self.note_received(&m);
                Err(false)
            }
            Ok(Ok(_)) => {
                close(h.s, Notification::new(5, 2)).await;
                Err(false)
            }
            Ok(Err(_)) => Err(false),
            Err(_) => {
                close(h.s, Notification::new(4, 0)).await;
                Err(false)
            }
        }
    }

    /// Get a second connection ready while a session is up. The neighbour's
    /// KEEPALIVE shows that it wants this one: it closes the loser of a
    /// collision instead.
    async fn takeover(&self, s: TcpStream) -> Result<Half, String> {
        let mut h = self.handshake(s, false).await?;
        h.s.write_all(&wire::keepalive()).await.map_err(|e| e.to_string())?;
        match tokio::time::timeout(Duration::from_secs(10), read_msg(&mut h.s, wire::MAX_MSG)).await {
            Ok(Ok(m)) if m[18] == wire::MSG_KEEPALIVE => {
                self.stats.sent(wire::MSG_KEEPALIVE, 1);
                self.stats.received(wire::MSG_KEEPALIVE);
                Ok(Half { confirmed: true, ..h })
            }
            _ => Err("not confirmed".into()),
        }
    }

    fn note_received(&self, m: &[u8]) {
        let n = Notification { code: m[19], sub: m[20], data: m[21..].to_vec() };
        if (n.code, n.sub) == (2, 2) && self.sess.dual_as.is_some() {
            self.other_as.fetch_xor(true, Relaxed);
        }
        module_api::info!("{}: received NOTIFICATION: {n}", self.name());
    }

    fn tune(&self, s: &Socket) -> io::Result<()> {
        let v6 = self.conf.addr.is_ipv6();
        let tos = self.sess.tos as u32;
        let _ = if v6 { s.set_tclass_v6(tos) } else { s.set_tos_v4(tos) };
        if let Some((idle, every, probes)) = self.sess.tcp_keepalive {
            let k = socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(idle.max(1) as u64))
                .with_interval(Duration::from_secs(every.max(1) as u64))
                .with_retries(probes.max(1) as u32);
            s.set_tcp_keepalive(&k)?;
        }
        s.set_tcp_nodelay(true)?;
        let ttl = match (self.conf.ttl_security, self.conf.ebgp_multihop, self.sess.ebgp) {
            (Some(_), ..) => 255,
            (None, Some(n), _) => n as u32,
            (None, None, true) => 1,
            _ => 64,
        };
        if v6 { s.set_unicast_hops_v6(ttl)? } else { s.set_ttl_v4(ttl)? }
        if let Some(h) = self.conf.ttl_security {
            let min = 256 - h as i32;
            let (l, n) = if v6 { (libc::IPPROTO_IPV6, 73 /* IPV6_MINHOPCOUNT */) } else { (libc::IPPROTO_IP, libc::IP_MINTTL) };
            setopt(s, l, n, &min)?;
        }
        if let Some(m) = self.conf.tcp_mss {
            s.set_tcp_mss(m as u32)?;
        }
        Ok(())
    }

    async fn dial(&self, connected: &AtomicBool) -> Result<Half, String> {
        let e = |e: io::Error| e.to_string();
        let to = scope::to_socket(self.conf.addr, self.conf.port);
        let s = Socket::new(Domain::for_address(to), Type::STREAM.nonblocking().cloexec(), None).map_err(e)?;
        self.tune(&s).map_err(e)?;
        let dev = self.conf.update_source.as_ref().filter(|x| x.parse::<IpAddr>().is_err());
        if let Some(v) = self.conf.interface.as_ref().or(self.sess.vrf.as_ref()) {
            s.bind_device(Some(v.as_bytes())).map_err(e)?;
        }
        if self.conf.ip_transparent {
            let (l, n) = if to.is_ipv6() { (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT) } else { (libc::IPPROTO_IP, libc::IP_TRANSPARENT) };
            setopt(&s, l, n, &1i32).map_err(e)?;
        }
        if let Some(a) = self.conf.update_source.as_ref().and_then(|x| x.parse::<IpAddr>().ok()) {
            s.set_reuse_address(true).map_err(e)?;
            s.bind(&SocketAddr::new(a, 0).into()).map_err(e)?;
        } else if let Some(d) = dev {
            let a = interface_addr(d, self.conf.addr.is_ipv6()).ok_or("update-source interface has no address")?;
            s.bind(&SocketAddr::new(a, 0).into()).map_err(e)?;
        }
        if self.conf.password.is_some() {
            set_md5(&s, self.conf.addr, self.conf.password.as_deref()).map_err(e)?;
        }
        let s = tokio::net::TcpSocket::from_std_stream(s.into());
        let limit = Duration::from_secs(self.conf.connect_retry.clamp(1, 120) as u64);
        let s = tokio::time::timeout(limit, s.connect(to)).await.map_err(|_| "connection timed out")?.map_err(e)?;
        connected.store(true, Relaxed);
        self.handshake(s, true).await
    }

    async fn handshake(&self, mut s: TcpStream, outgoing: bool) -> Result<Half, String> {
        if !outgoing {
            // Options that dial() sets before connecting.
            self.tune(&socket2::SockRef::from(&s)).map_err(|e| e.to_string())?;
        }
        let mut mine = open_message(&self.conf, &self.sess);
        if let (Some(a), true) = (self.sess.dual_as, self.other_as.load(Relaxed)) {
            mine.asn = a;
        }
        if self.conf.delay_open > 0 {
            // Let the neighbour speak first if it wants to.
            let _ = tokio::time::timeout(Duration::from_secs(self.conf.delay_open as u64), s.readable()).await;
        }
        let sent = mine.encode();
        s.write_all(&sent).await.map_err(|e| e.to_string())?;
        self.stats.sent(wire::MSG_OPEN, 1);
        self.state(3);
        dbg_peer!(debug::EVENTS, self.name(), "{} sending OPEN, version 4, my as {}, holdtime {}", self.name(), mine.asn, mine.hold);
        let m = match tokio::time::timeout(Duration::from_secs(240), read_msg(&mut s, wire::MAX_MSG)).await {
            Ok(Ok(m)) => m,
            Ok(Err(Fail::Bad(n))) => {
                let t = n.to_string();
                close(s, n).await;
                return Err(t);
            }
            Ok(Err(Fail::Io(e))) => return Err(e),
            Err(_) => {
                close(s, Notification::new(4, 0)).await;
                return Err("no OPEN received".into());
            }
        };
        self.stats.received(m[18]);
        dbg_peer!(debug::EVENTS, self.name(), "{} rcvd message type {}, length {}", self.name(), m[18], m.len());
        let checked = match m[18] {
            wire::MSG_OPEN => Open::decode(&m).and_then(|o| self.check(&mine, o)),
            wire::MSG_NOTIFICATION => {
                self.note_received(&m);
                return Err("NOTIFICATION received".into());
            }
            _ => Err(Notification::new(5, 1)),
        };
        match checked {
            Ok(neg) => {
                dbg_peer!(debug::EVENTS, self.name(), "{} rcvd OPEN, version 4, remote-as (in open) {}, holdtime {}, id {}", self.name(), neg.remote_as, neg.hold, std::net::Ipv4Addr::from(neg.remote_id));
                dbg_peer!(debug::AS4, self.name(), "{} 4-octet AS numbers: {}", self.name(), neg.as4);
                Ok(Half { s, neg: Negotiated { opens: Arc::new((sent, m)), ..neg }, outgoing, confirmed: false })
            }
            Err(n) => {
                module_api::info!("{}: OPEN rejected: {n}", self.name());
                let t = n.to_string();
                close(s, n).await;
                Err(t)
            }
        }
    }

    fn check(&self, mine: &Open, mut o: Open) -> Result<Negotiated, Notification> {
        use crate::config::RemoteAs::*;
        let ok = match self.conf.remote_as {
            As(a) => a == o.asn,
            Internal => o.asn == mine.asn,
            External => o.asn != mine.asn,
            Auto => true,
        };
        if !ok {
            return Err(Notification::with(2, 2, &o.asn.to_be_bytes()));
        }
        if o.router_id == mine.router_id && !self.ebgp(o.asn) {
            return Err(Notification::with(2, 3, &o.router_id));
        }
        if o.hold != 0 && o.hold < self.sess.min_hold {
            return Err(Notification::new(2, 6));
        }
        // Without its families we assume that the neighbour has ours.
        if self.conf.override_cap || !o.codes.contains(&wire::open::CAP_MP) {
            o.families = mine.families.clone();
        }
        if let Some(r) = mine.role {
            match o.role {
                Some(x) if !r.compatible(x) => return Err(Notification::new(2, 11)),
                None if self.conf.role_strict => return Err(Notification::new(2, 11)),
                _ => {}
            }
        }
        if self.conf.strict_capability && mine.families.iter().any(|f| !o.families.contains(f)) {
            return Err(Notification::new(2, 7));
        }
        let n = negotiate(mine, &o);
        if n.families.is_empty() {
            return Err(Notification::new(2, 7));
        }
        Ok(n)
    }

    /// Is a neighbour with this AS number external?
    fn ebgp(&self, asn: u32) -> bool {
        match self.conf.remote_as {
            crate::config::RemoteAs::Auto => asn != self.sess.asn,
            _ => self.sess.ebgp,
        }
    }

    async fn established(&self, h: Half, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> End {
        let epoch = EPOCH.fetch_add(1, Relaxed);
        let (Ok(local), Ok(remote)) = (h.s.local_addr(), h.s.peer_addr()) else { return End::Down };
        let hold = h.neg.hold;
        let (tx, out_rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let neg = h.neg;
        let (restartable, dynamic) = (neg.gr.is_some(), neg.dynamic);
        self.state(5);
        module_api::info!("{}: established", self.name());
        let ctx = ParseCtx {
            as4: neg.as4,
            ebgp: self.ebgp(neg.remote_as),
            confed: self.sess.confed,
            oad: self.conf.oad,
            aigp: self.conf.aigp,
            martian: self.sess.martian,
            discard: self.conf.discard_attrs.clone(),
            withdraw: self.conf.withdraw_attrs.clone(),
        };
        let max = if neg.ext_msg { wire::MAX_EXT_MSG } else { wire::MAX_MSG };
        let (families, addpath) = (Arc::new(Mutex::new(neg.families.clone())), neg.addpath_rx.clone());
        let ev = Event::Established {
            peer: self.peer,
            epoch,
            neg: Box::new(neg),
            local,
            remote,
            out: Outbox { tx, queued: queued.clone(), families: families.clone() },
        };
        if self.engine.send(ev).is_err() {
            return End::Stopped;
        }
        let (r, w) = h.s.into_split();
        let alive = Arc::new(Alive { start: Instant::now(), last: AtomicU64::new(0), busy: AtomicBool::new(false) });
        let reader = Reader {
            name: self.name(),
            peer: self.peer,
            epoch,
            ctx,
            families,
            addpath,
            max,
            stats: self.stats.clone(),
            engine: self.engine.clone(),
            alive: alive.clone(),
            rtt_limit: self.conf.shutdown_rtt,
            dynamic,
        };
        let ka = match (self.conf.keepalive, hold) {
            (_, 0) | (0, _) => None,
            (k, h) => Some(Duration::from_secs((k as u64).min(h as u64 / 3).max(1))),
        };
        let (close_tx, close_rx) = oneshot::channel::<Notification>();
        let mut rd = tokio::spawn(reader.run(r));
        let mut wr = tokio::spawn(writer(w, out_rx, close_rx, queued, ka, hold, self.stats.clone(), self.engine.clone(), self.name()));
        let mut close_tx = Some(close_tx);
        let limit = Duration::from_secs(hold as u64);
        let mut again: Option<Fut> = None;
        let (why, notify, end) = loop {
            let idle = alive.idle();
            let wake = if hold == 0 { Duration::from_secs(3600) } else { limit.saturating_sub(idle) + Duration::from_millis(10) };
            tokio::select! {
                r = &mut rd => {
                    let why = r.unwrap_or(Down::Lost("internal error"));
                    let n = if let Down::Sent(n) | Down::Shutdown(n) = &why { Some(n.clone()) } else { None };
                    break (why, n, End::Down);
                }
                r = &mut wr => {
                    // The engine closed the session, or writing failed.
                    let why = r.unwrap_or(Down::Lost("internal error"));
                    let end = if matches!(why, Down::Sent(_)) { wait_stop(rx).await } else { End::Down };
                    break (why, None, end);
                }
                c = rx.recv() => match c {
                    Some(Cmd::Stop(n)) => break (Down::Sent(n.clone()), Some(n), End::Stopped),
                    None => {
                        // The engine has ended. What it sent last is still to be written, above
                        // all the reason: without it the neighbour would keep our routes.
                        let last = tokio::time::timeout(Duration::from_secs(1), &mut wr).await;
                        let why = last.ok().and_then(|r| r.ok()).filter(|w| matches!(w, Down::Sent(_)));
                        break (why.unwrap_or(Down::Lost("shut down")), None, End::Stopped);
                    }
                    Some(Cmd::Conf(c)) => self.set_next(c),
                    // RFC 4724 4.2: a restarting peer opens a new connection.
                    // It counts once a valid OPEN has arrived on it.
                    Some(Cmd::Incoming(s)) if restartable => again = Some(Box::pin(self.takeover(s))),
                    Some(Cmd::Incoming(s)) => close(s, Notification::cease(7, "")).await,
                },
                r = async { again.as_mut().unwrap().await }, if again.is_some() => {
                    again = None;
                    self.state(5);
                    if let Ok(h) = r {
                        // The old connection may still tell why it ended.
                        let why = tokio::time::timeout(Duration::from_millis(100), &mut rd).await;
                        let why = why.ok().and_then(|r| r.ok()).filter(|w| matches!(w, Down::Received(_)));
                        break (why.unwrap_or(Down::Lost("replaced by a new connection")), None, End::Replaced(h));
                    }
                }
                _ = tokio::time::sleep(wake) => {
                    if hold != 0 && alive.idle() >= limit {
                        let n = Notification::new(4, 0);
                        break (Down::Sent(n.clone()), Some(n), End::Down);
                    }
                }
            }
        };
        rd.abort();
        if let (Some(n), Some(c)) = (notify, close_tx.take()) {
            let _ = c.send(n);
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut wr).await;
        }
        wr.abort();
        module_api::info!("{}: down: {why:?}", self.name());
        let _ = self.engine.send(Event::Down { peer: self.peer, epoch, why });
        end
    }
}

/// After the engine closed a session, its `Stop` follows right away.
async fn wait_stop(rx: &mut mpsc::UnboundedReceiver<Cmd>) -> End {
    loop {
        match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            Ok(Some(Cmd::Stop(_))) | Ok(None) => return End::Stopped,
            Ok(Some(Cmd::Incoming(_) | Cmd::Conf(_))) => {}
            Err(_) => return End::Down,
        }
    }
}

/// (interface, address, prefix length) of everything configured.
pub fn interface_addrs() -> Vec<(String, IpAddr, u8)> {
    let ip = |a: Option<nix::sys::socket::SockaddrStorage>| -> Option<IpAddr> {
        let a = a?;
        a.as_sockaddr_in().map(|a| a.ip().into()).or(a.as_sockaddr_in6().map(|a| a.ip().into()))
    };
    let ones = |m: IpAddr| match m {
        IpAddr::V4(m) => u32::from(m).leading_ones(),
        IpAddr::V6(m) => u128::from(m).leading_ones(),
    } as u8;
    let all = nix::ifaddrs::getifaddrs().into_iter().flatten();
    all.filter_map(|i| Some((i.interface_name, ip(i.address)?, ip(i.netmask).map_or(0, ones)))).collect()
}

/// First address of an interface, for `update-source <interface>`. Not 127.0.0.1 or
/// ::1: the kernel gives them to `lo`, before the router's own.
pub fn interface_addr(name: &str, v6: bool) -> Option<IpAddr> {
    interface_addrs()
        .into_iter()
        .filter(|(n, a, _)| n == name && a.is_ipv6() == v6)
        .map(|x| x.1)
        .find(|a| !a.is_loopback() && !matches!(a, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80))
}

async fn close(mut s: TcpStream, n: Notification) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = s.write_all(&n.encode()).await;
        let _ = s.shutdown().await;
    })
    .await;
}

enum Fail {
    Io(String),
    Bad(Notification),
}

async fn read_msg(s: &mut TcpStream, max: usize) -> Result<Vec<u8>, Fail> {
    let io = |e: io::Error| Fail::Io(e.to_string());
    let mut m = vec![0; HEADER_LEN];
    s.read_exact(&mut m).await.map_err(io)?;
    let (len, _) = wire::parse_header(&m, max).map_err(Fail::Bad)?;
    m.resize(len, 0);
    s.read_exact(&mut m[HEADER_LEN..]).await.map_err(io)?;
    Ok(m)
}

/// Tracks when the peer was last heard. While the reader waits for the
/// engine, the peer is not to blame for silence.
struct Alive {
    start: Instant,
    last: AtomicU64,
    busy: AtomicBool,
}

impl Alive {
    fn touch(&self) {
        self.last.store(self.start.elapsed().as_millis() as u64, Relaxed);
    }
    fn idle(&self) -> Duration {
        if self.busy.load(Relaxed) {
            return Duration::ZERO;
        }
        self.start.elapsed().saturating_sub(Duration::from_millis(self.last.load(Relaxed)))
    }
}

struct Reader {
    peer: u16,
    epoch: u32,
    ctx: ParseCtx,
    /// The engine changes them if capabilities do.
    families: Arc<Mutex<Vec<Family>>>,
    addpath: Vec<Family>,
    max: usize,
    stats: Arc<Stats>,
    engine: Sender<Event>,
    alive: Arc<Alive>,
    /// Highest round trip time (ms) and how often it may be exceeded.
    rtt_limit: Option<(u32, u8)>,
    dynamic: bool,
    name: String,
}

/// Bytes parsed per batch, and batches one session may have in flight.
const READ_BUF: usize = 128 << 10;
const IN_FLIGHT: usize = 4;

impl Reader {
    async fn run(self, mut r: tokio::net::tcp::OwnedReadHalf) -> Down {
        let sem = Arc::new(Semaphore::new(IN_FLIGHT));
        // Grows to READ_BUF only while the peer sends that much at once.
        let mut buf = vec![0u8; 4096.max(self.max.min(8192))];
        let mut n = 0;
        let mut slow = 0u32;
        // Messages may be left in the buffer.
        let mut left = false;
        loop {
            if !std::mem::take(&mut left) {
                match r.read(&mut buf[n..]).await {
                    Ok(0) => return Down::Lost("connection closed by peer"),
                    Ok(k) => n += k,
                    Err(_) => return Down::Lost("connection failed"),
                }
            }
            let families = self.families.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let mut caps = None;
            self.alive.touch();
            let mut b = Batch::default();
            let mut o = 0;
            let mut fail = None;
            while fail.is_none() && caps.is_none() && n - o >= HEADER_LEN {
                let (len, typ) = match wire::parse_header(&buf[o..o + HEADER_LEN], self.max) {
                    Ok(x) => x,
                    Err(e) => {
                        fail = Some(Down::Sent(e));
                        break;
                    }
                };
                if buf.len() < len {
                    buf.resize(len, 0);
                }
                if n - o < len {
                    break;
                }
                let m = &buf[o..o + len];
                o += len;
                self.stats.received(typ);
                match typ {
                    wire::MSG_UPDATE => {
                        if let Err(e) = update::parse(m, &self.ctx, &families, &self.addpath, &mut b) {
                            fail = Some(Down::Sent(e));
                        }
                    }
                    wire::MSG_KEEPALIVE => {
                        dbg_peer!(debug::KEEPALIVE, self.name, "{} KEEPALIVE rcvd", self.name);
                        let rtt = tcp_rtt(r.as_ref());
                        self.stats.rtt.store(rtt, Relaxed);
                        match self.rtt_limit {
                            Some((max, times)) if rtt > max => {
                                slow += 1;
                                if slow > times as u32 {
                                    let why = format!("shutdown due to high round-trip-time ({rtt}ms > {max}ms, hit {slow} times)");
                                    fail = Some(Down::Shutdown(Notification::cease(2, &why)));
                                }
                            }
                            _ => slow = slow.saturating_sub(1),
                        }
                    }
                    wire::MSG_CAPABILITY if self.dynamic => {
                        // What follows may depend on it.
                        caps = Some(parse_capabilities(&m[19..]));
                    }
                    wire::MSG_NOTIFICATION => {
                        fail = Some(Down::Received(Notification { code: m[19], sub: m[20], data: m[21..].to_vec() }));
                    }
                    wire::MSG_ROUTE_REFRESH => {
                        let f = Family::from_afi_safi(u16::from_be_bytes([m[19], m[20]]), m[22]);
                        if let Some(f) = f.filter(|f| families.contains(f)) {
                            if len > 23 {
                                let entries = parse_orf(f, &m[23..]);
                                let _ = self.engine.send(Event::Orf { peer: self.peer, epoch: self.epoch, family: f, entries });
                            } else {
                                b.runs.push(Run::Refresh(f, m[21]));
                            }
                        }
                    }
                    wire::MSG_CAPABILITY => fail = Some(Down::Sent(Notification::with(1, 3, &[typ]))),
                    _ => fail = Some(Down::Sent(Notification::new(5, 3))),
                }
            }
            if o > 0 && self.stats.tap.load(Relaxed) {
                let _ = self.engine.send(Event::Tap { peer: self.peer, epoch: self.epoch, data: buf[..o].to_vec() });
            }
            buf.copy_within(o..n, 0);
            let full = n == buf.len();
            n -= o;
            if full && buf.len() < READ_BUF {
                buf.resize((buf.len() * 4).min(READ_BUF), 0);
            } else if !full && n == 0 && o < 4096 && buf.len() > 8192 {
                buf = vec![0; 8192];
            }
            if !b.runs.is_empty() || b.errors > 0 {
                b.nlri.shrink_to_fit();
                self.alive.busy.store(true, Relaxed);
                let permit = sem.clone().acquire_owned().await.ok();
                self.alive.touch();
                self.alive.busy.store(false, Relaxed);
                if self.engine.send(Event::Updates { peer: self.peer, epoch: self.epoch, batch: b, permit }).is_err() {
                    return Down::Lost("shutting down");
                }
            }
            if let Some(f) = fail {
                return f;
            }
            if let Some(caps) = caps {
                let (done, wait) = oneshot::channel();
                let _ = self.engine.send(Event::Capability { peer: self.peer, epoch: self.epoch, caps, done });
                self.alive.busy.store(true, Relaxed);
                let _ = wait.await;
                self.alive.touch();
                self.alive.busy.store(false, Relaxed);
                left = true;
            }
        }
    }
}

/// (set, code, value) in a CAPABILITY message (draft-ietf-idr-dynamic-cap).
fn parse_capabilities(d: &[u8]) -> Vec<(bool, u8, Vec<u8>)> {
    let mut r = Rd(d);
    let mut out = vec![];
    while let (Some(action), Some(code), Some(len)) = (r.u8(), r.u8(), r.u8()) {
        let Some(v) = r.take(len as usize) else { break };
        out.push((action == 0, code, v.to_vec()));
    }
    out
}

/// Smoothed round trip time in milliseconds.
fn tcp_rtt(s: &TcpStream) -> u32 {
    sys::tcp_rtt(s).map_or(0, |us| us / 1000)
}

/// Address-prefix ORF entries (RFC 5292).
fn parse_orf(f: Family, d: &[u8]) -> Vec<OrfOp> {
    let mut out = vec![];
    let mut r = Rd(d);
    let _when = r.u8();
    while let (Some(t), Some(l)) = (r.u8(), r.u16()) {
        let Some(b) = r.take(l as usize) else { break };
        if t != 64 {
            continue;
        }
        let mut e = Rd(b);
        let v6 = f.afi_safi().0 == 2;
        let max = if v6 { 128 } else { 32 };
        while let Some(h) = e.u8() {
            let action = h >> 6;
            if action == 2 {
                out.push(OrfOp::Clear);
                continue;
            }
            let one = (|| {
                let (seq, min, mx, len) = (e.u32()?, e.u8()?, e.u8()?, e.u8()?);
                let p = e.take((len as usize).div_ceil(8))?;
                let a: IpAddr = if v6 {
                    let mut x = [0u8; 16];
                    x.get_mut(..p.len())?.copy_from_slice(p);
                    Ipv6Addr::from(x).into()
                } else {
                    let mut x = [0u8; 4];
                    x.get_mut(..p.len())?.copy_from_slice(p);
                    Ipv4Addr::from(x).into()
                };
                Some((seq, min, mx, Prefix::new(a, len)?))
            })();
            let Some((seq, min, mx, prefix)) = one else { return out };
            out.push(if action == 1 {
                OrfOp::Remove { seq }
            } else {
                let (ge, le) = match (min, mx) {
                    (0, 0) => (prefix.len, prefix.len),
                    (g, 0) => (g, max),
                    (0, l) => (prefix.len, l),
                    (g, l) => (g, l),
                };
                OrfOp::Add { seq, rule: PrefixRule { permit: h & 0x20 == 0, prefix, ge, le, any: false, wild: None } }
            });
        }
    }
    out
}

/// `len` bytes have left the queue. Returns how many are left.
fn sent(queued: &AtomicUsize, engine: &Sender<Event>, len: usize) -> usize {
    let left = queued.fetch_sub(len, Relaxed) - len;
    if left <= HIGH_WATER / 2 && left + len > HIGH_WATER / 2 {
        let _ = engine.send(Event::Drained);
    }
    left
}

#[allow(clippy::too_many_arguments)]
async fn writer(
    mut w: tokio::net::tcp::OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<Out>,
    mut close: oneshot::Receiver<Notification>,
    queued: Arc<AtomicUsize>,
    keepalive: Option<Duration>,
    hold: u16,
    stats: Arc<Stats>,
    engine: Sender<Event>,
    name: String,
) -> Down {
    // RFC 9687: give up on a peer that stops reading.
    let send_hold = Duration::from_secs(if hold == 0 { 3600 } else { (hold as u64 * 2).max(480) });
    let mut scratch: Vec<u8> = vec![];
    let every = keepalive.unwrap_or(Duration::from_secs(3600));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut closed = false;
    loop {
        tokio::select! {
            biased;
            n = &mut close, if !closed => match n {
                Ok(n) => {
                    let _ = w.write_all(&n.encode()).await;
                    stats.sent(wire::MSG_NOTIFICATION, 1);
                    let _ = w.shutdown().await;
                    return Down::Sent(n);
                }
                Err(_) => closed = true,
            },
            _ = tick.tick(), if keepalive.is_some() => {
                if w.write_all(&wire::keepalive()).await.is_err() {
                    return Down::Lost("connection failed");
                }
                stats.sent(wire::MSG_KEEPALIVE, 1);
                dbg_peer!(debug::KEEPALIVE, name, "{name} sending KEEPALIVE");
            }
            o = rx.recv() => {
                let Some(o) = o else {
                    // The engine dropped the session; the main task decides.
                    return Down::Lost("session dropped");
                };
                if o.is_void() {
                    let Out::Shared(p, ..) = o else { continue };
                    sent(&queued, &engine, p.data.len());
                    continue;
                }
                let data: &[u8] = match &o {
                    Out::Own(v) => {
                        stats.sent(v.get(18).copied().unwrap_or(0), 1);
                        v
                    }
                    Out::Shared(p, patch, _) => {
                        stats.sent(wire::MSG_UPDATE, p.messages as u64);
                        if p.nh_offsets.is_empty() {
                            &p.data
                        } else {
                            scratch.clear();
                            scratch.extend_from_slice(&p.data);
                            for &o in &p.nh_offsets {
                                scratch[o as usize..o as usize + patch.len()].copy_from_slice(patch);
                            }
                            &scratch
                        }
                    }
                    Out::Close(n) => {
                        let _ = w.write_all(&n.encode()).await;
                        stats.sent(wire::MSG_NOTIFICATION, 1);
                        let _ = w.shutdown().await;
                        return Down::Sent(n.clone());
                    }
                };
                let len = data.len();
                match tokio::time::timeout(send_hold, w.write_all(data)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return Down::Lost("connection failed"),
                    Err(_) => return Down::Sent(Notification::new(8, 0)),
                }
                let left = sent(&queued, &engine, len);
                if left == 0 && scratch.capacity() > 64 << 10 {
                    scratch = vec![];
                }
            }
        }
    }
}
