//! BGP sessions: TCP transport, the finite state machine, reading and
//! writing. One task per neighbour drives connection setup; an established
//! session adds a reader and a writer task.

use crate::debug::{self, dbg_peer};
use crate::config::PeerConf;
use crate::engine::{Ctl, Down, Event, OrfOp, Out, Outbox, Resting, SessionConf, Stats, Step, Told, HIGH_WATER, REPLACED};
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
use sys::setopt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

/// Session states for display, stored in `Stats::state`.
pub const STATES: [&str; 6] = ["Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"];

static EPOCH: AtomicU32 = AtomicU32::new(1);

enum Cmd {
    /// For the next session.
    Conf(Box<(PeerConf, SessionConf)>),
    Incoming(TcpStream),
    Stop(Notification),
    Step(Step),
}

struct Entry {
    peer: u16,
    vrf: Option<String>,
    addr: IpAddr,
    password: Option<String>,
    /// From a listen range, which has the password for all its neighbours.
    dynamic: bool,
    /// The refusal of its connections was logged.
    refused: bool,
    tx: mpsc::UnboundedSender<Cmd>,
}

impl Entry {
    fn new(peer: u16, c: &PeerConf, sess: &SessionConf) -> (Entry, mpsc::UnboundedReceiver<Cmd>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Entry { peer, vrf: sess.vrf.clone(), addr: c.addr, password: c.password.clone(), dynamic: c.dynamic, refused: false, tx }, rx)
    }

    /// Do connections from this neighbour come to the sockets of that VRF?
    fn arrives(&self, vrf: &Option<String>) -> bool {
        self.vrf == *vrf || vrf.is_none() && beside(&self.vrf, self.addr)
    }

    /// The key that the listening sockets need for this neighbour alone.
    fn own_key(&self) -> Option<&str> {
        self.password.as_deref().filter(|_| !self.dynamic)
    }
}

struct Accepted {
    vrf: Option<String>,
    from: SocketAddr,
    s: TcpStream,
    asked: bool,
}

/// Listening sockets of one VRF.
#[derive(Default)]
struct Listener {
    fds: Vec<Arc<TcpListener>>,
    tasks: JoinSet<()>,
    /// The kernel drops what comes from here without the right password.
    checked: HashSet<Prefix>,
}

impl Listener {
    fn add(&mut self, vrf: &Option<String>, s: TcpListener) {
        if let Ok(a) = s.local_addr() {
            LISTENING.lock().unwrap_or_else(|e| e.into_inner()).push((vrf.clone(), s.as_raw_fd(), a));
        }
        self.fds.push(Arc::new(s));
    }

    /// Until `tasks` are ended. Then connections wait in the kernel.
    fn accept(&mut self, vrf: &Option<String>, tx: &mpsc::UnboundedSender<Accepted>) {
        for s in self.fds.iter().filter(|_| self.tasks.len() < self.fds.len()).cloned().collect::<Vec<_>>() {
            let (tx, vrf) = (tx.clone(), vrf.clone());
            self.tasks.spawn(async move {
                loop {
                    match s.accept().await {
                        Ok((c, from)) => {
                            let _ = tx.send(Accepted { vrf: vrf.clone(), from, s: c, asked: false });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
            });
        }
    }

    /// Have the kernel check the password of who connects from these addresses.
    fn set_key(&mut self, of: Prefix, key: Option<&str>) {
        let of = Prefix { addr: scope::bare(of.addr), ..of };
        let fds = self.fds.iter().filter(|fd| fd.local_addr().is_ok_and(|a| a.is_ipv4() == of.addr.is_ipv4()));
        if key_all(fds.map(|fd| &**fd), of, key) {
            self.checked.insert(of);
        } else {
            self.checked.remove(&of);
        }
    }

    fn checks(&self, a: IpAddr) -> bool {
        let a = scope::bare(a);
        self.checked.contains(&Prefix::host(a)) || self.checked.iter().any(|p| p.contains_addr(a))
    }
}

/// All keys that belong to the sockets of a VRF.
fn keys(vrf: &Option<String>, peers: &HashMap<u16, Entry>, ranges: &HashMap<Option<String>, Vec<(Prefix, String)>>) -> Vec<(Prefix, String)> {
    let own = peers.values().filter(|e| e.arrives(vrf)).filter_map(|e| Some((Prefix::host(scope::bare(e.addr)), e.own_key()?.to_string())));
    ranges.get(vrf).into_iter().flatten().cloned().chain(own).collect()
}

/// Set a key for listening sockets, which are of the same address family. `true`: from now on
/// the kernel drops everything from there that is not signed with it.
fn key_all<'a, S: AsRawFd + 'a>(fds: impl Iterator<Item = &'a S>, of: Prefix, key: Option<&str>) -> bool {
    let mut ok = key.is_some();
    for fd in fds {
        if let (Err(e), true) = (set_md5(fd, of, key), key.is_some()) {
            let one = of == Prefix::host(of.addr);
            let why = match e.raw_os_error() {
                Some(libc::ENOPROTOOPT) if !one => "the password of a listen range needs Linux 4.13".into(),
                _ => format!("TCP MD5: {e}"),
            };
            module_api::error!("{}: {why}; connections from there are refused", if one { of.addr.to_string() } else { of.to_string() });
            ok = false;
        }
    }
    ok
}

impl Drop for Listener {
    fn drop(&mut self) {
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
    // Passwords of listen ranges.
    let mut ranges: HashMap<Option<String>, Vec<(Prefix, String)>> = HashMap::new();
    let mut default = false;
    let mut rpki: HashMap<Option<String>, JoinSet<()>> = HashMap::new();
    let mut bmp: HashMap<u32, JoinSet<()>> = HashMap::new();
    let mut tasks = JoinSet::new();
    // Perhaps another process goes on: no new connections.
    let mut calm = false;
    let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<Accepted>();
    loop {
        tokio::select! {
            biased;
            c = ctl.recv() => match c {
                None => break,
                Some(Ctl::Start { peer, conf, sess, stats }) => {
                    // Incoming SYNs are checked against the listener's keys.
                    let (e, rx) = Entry::new(peer, &conf, &sess);
                    let old = peers.get(&peer).filter(|o| o.own_key().is_some());
                    for (v, l) in &mut listeners {
                        if let Some(o) = old.filter(|o| o.arrives(v) && (o.addr != e.addr || e.own_key().is_none())) {
                            l.set_key(Prefix::host(o.addr), None);
                        }
                        if e.own_key().is_some() && e.arrives(v) {
                            l.set_key(Prefix::host(e.addr), e.own_key());
                        }
                    }
                    peers.insert(peer, e);
                    let p = Task { peer, conf: *conf, sess: *sess, stats, engine: engine.clone(), other_as: false.into(), next: Default::default(), calm: calm.into(), back: acc_tx.clone() };
                    tasks.spawn(p.run(rx, None));
                }
                Some(Ctl::Adopt(l)) => {
                    EPOCH.fetch_max(l.epoch.saturating_add(1), Relaxed);
                    let (e, rx) = Entry::new(l.peer, &l.conf, &l.sess);
                    if e.password.is_some() {
                        // The socket has it, but maybe that process did not know if it failed. The
                        // key of a dynamic neighbour comes from before ranges had keys.
                        for (_, s) in listeners.iter_mut().filter(|(v, _)| e.arrives(v)) {
                            s.set_key(Prefix::host(e.addr), e.own_key());
                        }
                    }
                    peers.insert(l.peer, e);
                    let other_as = l.sess.dual_as.is_some() && l.neg.local_as != l.sess.local_as;
                    let p = Task { peer: l.peer, conf: l.conf, sess: l.sess, stats: l.stats, engine: engine.clone(), other_as: other_as.into(), next: Default::default(), calm: calm.into(), back: acc_tx.clone() };
                    let u = Up { epoch: l.epoch, neg: l.neg, fd: l.fd, families: l.families, out: l.out, queued: l.queued, before: Some((l.read, l.slow, l.at, l.more)) };
                    tasks.spawn(p.run(rx, Some(Box::new(u))));
                }
                Some(Ctl::Listeners { all, default: d }) => {
                    default = d;
                    for (vrf, fd) in all {
                        match TcpListener::from_std(fd.into()) {
                            Ok(s) => listeners.entry(vrf.clone()).or_default().add(&vrf, s),
                            Err(e) => module_api::error!("cannot listen on port {}: {e}", opt.port),
                        }
                    }
                    for (v, l) in &mut listeners {
                        for (of, key) in keys(v, &peers, &ranges) {
                            l.set_key(of, Some(&key));
                        }
                        l.accept(v, &acc_tx);
                    }
                }
                Some(Ctl::Keys { vrf, keys: new }) => {
                    let old = ranges.insert(vrf.clone(), new).unwrap_or_default();
                    if let Some(l) = listeners.get_mut(&vrf).filter(|_| ranges[&vrf] != old) {
                        // That of a single address can take the place of a neighbour's own.
                        for (of, _) in &old {
                            l.set_key(*of, None);
                        }
                        for (of, key) in keys(&vrf, &peers, &ranges) {
                            l.set_key(of, Some(&key));
                        }
                    }
                }
                Some(Ctl::Rest(step)) => {
                    calm = !matches!(step, Step::Resume);
                    match &step {
                        Step::Calm(_) => for l in listeners.values_mut() {
                            l.tasks.shutdown().await;
                        }
                        Step::Tell(to) => for (v, l) in &listeners {
                            for s in &l.fds {
                                let _ = to.send(s.as_fd().try_clone_to_owned().map(|fd| Told::Listener(v.clone(), fd)));
                            }
                        }
                        Step::Resume => listeners.iter_mut().for_each(|(v, l)| l.accept(v, &acc_tx)),
                        // The other process wants these ports.
                        Step::Release(_) => {
                            for set in rpki.values_mut().chain(bmp.values_mut()).chain(listeners.values_mut().map(|l| &mut l.tasks)) {
                                set.shutdown().await;
                            }
                            (rpki, bmp, listeners) = Default::default();
                        }
                        Step::Park(_) => {}
                    }
                    for e in peers.values() {
                        let _ = e.tx.send(Cmd::Step(step.clone()));
                    }
                }
                Some(Ctl::Listen { vrf, on }) => {
                    // A VRF device can come back under a new index.
                    if !on || vrf.is_some() || !default {
                        close_all(listeners.remove(&vrf)).await;
                    }
                    if vrf.is_none() {
                        default = on;
                    }
                    if on && opt.port != 0 && !listeners.contains_key(&vrf) {
                        match listen(&vrf, &opt, keys(&vrf, &peers, &ranges), &acc_tx) {
                            Ok(l) => drop(listeners.insert(vrf, l)),
                            Err(e) => module_api::error!("cannot listen on port {}: {e}", opt.port),
                        }
                    }
                    if vrfs_are_new() {
                        // See `beside`.
                        let vrfs = listeners.keys().any(Option::is_some);
                        if !default && !vrfs {
                            close_all(listeners.remove(&None)).await;
                        } else if let (false, std::collections::hash_map::Entry::Vacant(v)) = (default, listeners.entry(None)) {
                            let six = Options { listen: opt.listen.iter().copied().filter(IpAddr::is_ipv6).collect(), ..opt.clone() };
                            if let (false, Ok(l)) = (six.listen.is_empty() || opt.port == 0, listen(&None, &six, keys(&None, &peers, &ranges), &acc_tx)) {
                                v.insert(l);
                            }
                        }
                    }
                }
                Some(Ctl::Rpki { run, conf, before }) => {
                    // Dropping the old set ends its tasks.
                    let mut set = JoinSet::new();
                    for server in 0..conf.caches.len() {
                        let (tx, vrf) = (engine.clone(), conf.vrf.clone());
                        let emit = move |what| tx.send(Event::Rpki(crate::rpki::Update { vrf: vrf.clone(), run, server, what })).is_ok();
                        set.spawn(crate::rpki::client(conf.clone(), server, before.get(server).copied().flatten(), emit));
                    }
                    rpki.insert(conf.vrf, set);
                }
                Some(Ctl::Bmp { run, conf }) => {
                    bmp.remove(&run);
                    if let Some((t, status)) = conf {
                        let mut set = JoinSet::new();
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
                        for (_, l) in listeners.iter_mut().filter(|(v, _)| e.own_key().is_some() && e.arrives(v)) {
                            l.set_key(Prefix::host(e.addr), None);
                        }
                        let _ = e.tx.send(Cmd::Stop(why));
                    }
                }
            },
            Some(_) = tasks.join_next() => {}
            Some(a) = acc_rx.recv(), if !calm => {
                let ip = scope::from_socket(a.from);
                // Several instances can have the same neighbour: the first one gets it.
                let find = |same: &dyn Fn(&Entry) -> bool| peers.values().filter(|e| e.addr == ip && same(e)).map(|e| e.peer).min();
                match find(&|e| e.vrf == a.vrf).or_else(|| find(&|e| beside(&e.vrf, ip))).and_then(|p| peers.get_mut(&p)) {
                    // Nobody has checked that it knows the password.
                    Some(e) if e.password.is_some() && !listeners.get(&a.vrf).is_some_and(|l| l.checks(ip)) => {
                        if !std::mem::replace(&mut e.refused, true) {
                            module_api::error!("{}: connection refused: the kernel could not check its password", scope::bare(ip));
                        }
                    }
                    Some(e) => {
                        // It can have connected just before the password was set or changed.
                        // With this one, it gets no further without knowing it. If this fails,
                        // there was no key to remove, or no kernel that knows any.
                        let _ = set_md5(&a.s, Prefix::host(ip), e.password.as_deref());
                        let _ = e.tx.send(Cmd::Incoming(a.s));
                    }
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

/// Its tasks have the sockets too, and before they have ended nobody else can listen there.
async fn close_all(l: Option<Listener>) {
    if let Some(mut l) = l {
        l.tasks.shutdown().await;
    }
}

/// The keys are there before anybody can connect.
fn listen(vrf: &Option<String>, opt: &Options, keys: Vec<(Prefix, String)>, tx: &mpsc::UnboundedSender<Accepted>) -> io::Result<Listener> {
    let mut l = Listener::default();
    let mut err = None;
    let mut bound = vec![];
    for a in &opt.listen {
        let r = (|| -> io::Result<Socket> {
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
            Ok(s)
        })();
        match r {
            Ok(s) => bound.push((a.is_ipv4(), s)),
            Err(e) => err = Some(e),
        }
    }
    for (of, key) in keys {
        if key_all(bound.iter().filter(|s| s.0 == of.addr.is_ipv4()).map(|s| &s.1), of, Some(&key)) {
            l.checked.insert(of);
        }
    }
    for (_, s) in bound {
        match s.listen(128).and_then(|()| TcpListener::from_std(s.into())) {
            Ok(s) => l.add(vrf, s),
            Err(e) => err = Some(e),
        }
    }
    l.accept(vrf, tx);
    match (l.fds.is_empty(), err) {
        (true, Some(e)) => Err(e),
        _ => Ok(l),
    }
}

fn set_md5(fd: &impl AsRawFd, of: Prefix, key: Option<&str>) -> io::Result<()> {
    sys::tcp_md5(fd, scope::bare(of.addr), Some(of.len), key.unwrap_or(""))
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
    /// Set up no connections for now.
    calm: AtomicBool,
    /// For connections that are not ours after all.
    back: mpsc::UnboundedSender<Accepted>,
}

/// A connection whose OPENs have been exchanged.
struct Half {
    s: TcpStream,
    neg: Negotiated,
    outgoing: bool,
    /// KEEPALIVEs have been exchanged as well.
    confirmed: bool,
}

/// A session that is up.
struct Up {
    epoch: u32,
    neg: Negotiated,
    fd: OwnedFd,
    families: Arc<Mutex<Vec<Family>>>,
    out: mpsc::UnboundedReceiver<Out>,
    queued: Arc<AtomicUsize>,
    /// Another process had it: see `read`, `slow`, `at` and `more` of [`Resting`].
    before: Option<(Vec<u8>, u32, usize, Option<OwnedFd>)>,
}

/// What becomes of the task that reads or writes.
enum Ended<T> {
    Down(Down),
    /// Can be started again.
    Parked(Box<T>),
}

enum End {
    Stopped,
    Down,
    /// The neighbour has connected again already.
    Again(TcpStream),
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
        version: c.cap_version.map(|old| (format!("frr-rust/{}", module_api::version()), old)),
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

    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Cmd>, mut up: Option<Box<Up>>) {
        let mut pending: Option<Half> = None;
        let mut again: Option<TcpStream> = None;
        let mut first = up.is_none();
        loop {
            if let Some(c) = self.next.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
                (self.conf, self.sess) = *c;
            }
            let end = match up.take() {
                Some(u) => self.up(*u, &mut rx).await,
                None => {
                    let h = match self.establish(&mut rx, pending.take(), again.take(), first).await {
                        Some(h) => h,
                        None if self.next.get_mut().unwrap_or_else(|e| e.into_inner()).is_some() => continue,
                        None => break,
                    };
                    first = false;
                    self.established(h, &mut rx).await
                }
            };
            match end {
                End::Stopped => break,
                End::Down => {}
                End::Again(s) => again = Some(s),
                End::Replaced(s) => pending = Some(s),
            }
            self.state(0);
        }
        self.state(0);
    }

    /// Get to the point where KEEPALIVEs have been exchanged. `None` = stop.
    async fn establish(&self, rx: &mut mpsc::UnboundedReceiver<Cmd>, first_in: Option<Half>, again: Option<TcpStream>, now: bool) -> Option<Half> {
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
        let mut inc: Option<Fut> = again.map(|s| Box::pin(self.handshake(s, false)) as Fut);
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
                    Some(Cmd::Step(Step::Release(_))) => {
                        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        return None;
                    }
                    Some(Cmd::Step(s)) => {
                        let calm = !matches!(s, Step::Resume);
                        if calm {
                            (inc, out, spare) = (None, None, None);
                            self.state(0);
                        } else if self.calm.load(Relaxed) {
                            timer.as_mut().reset(tokio::time::Instant::now());
                        }
                        self.calm.store(calm, Relaxed);
                        continue;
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
                _ = &mut timer, if !self.calm.load(Relaxed) => {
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
        // `Err`: what to say at the end.
        let r = {
            let answer = tokio::time::timeout(limit, read_msg(&mut h.s, wire::MAX_MSG));
            tokio::pin!(answer);
            let mut _done = None;
            loop {
                tokio::select! {
                    m = &mut answer => break Ok(m),
                    c = rx.recv() => match c {
                        Some(Cmd::Incoming(s)) => drop(s),
                        Some(Cmd::Step(s)) => {
                            self.calm.store(!matches!(s, Step::Resume), Relaxed);
                            match s {
                                // For the neighbour the session is up, or will be in a moment.
                                Step::Calm(d) => _done = Some(d),
                                Step::Park(_) => return Err(false),
                                Step::Release(_) => break Err(None),
                                Step::Tell(_) | Step::Resume => {}
                            }
                        }
                        Some(Cmd::Conf(c)) => {
                            self.set_next(c);
                            break Err(Some(Notification::cease(6, "")));
                        }
                        Some(Cmd::Stop(n)) => break Err(Some(n)),
                        None => break Err(None),
                    },
                }
            }
        };
        let r = match r {
            Ok(m) => m,
            Err(n) => {
                if let Some(n) = n {
                    close(h.s, n).await;
                }
                return Err(true);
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
            set_md5(&s, Prefix::host(self.conf.addr), self.conf.password.as_deref()).map_err(e)?;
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
            self.state(1);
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
        let Ok(fd) = h.s.into_std().map(OwnedFd::from) else { return End::Down };
        let (tx, out) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        self.state(5);
        module_api::info!("{}: established", self.name());
        let families = Arc::new(Mutex::new(h.neg.families.clone()));
        let ev = Event::Established {
            peer: self.peer,
            epoch,
            neg: Box::new(h.neg.clone()),
            local,
            remote,
            out: Outbox { tx, queued: queued.clone(), families: families.clone() },
        };
        if self.engine.send(ev).is_err() {
            return End::Stopped;
        }
        self.up(Up { epoch, neg: h.neg, fd, families, out, queued, before: None }, rx).await
    }

    /// Read and write until a session ends.
    async fn up(&self, u: Up, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> End {
        let Up { epoch, neg, fd, families, out, queued, before } = u;
        let down = |why: Down| {
            module_api::info!("{}: down: {why:?}", self.name());
            let _ = self.engine.send(Event::Down { peer: self.peer, epoch, why });
        };
        let Ok(s) = TcpStream::from_std(fd.into()) else {
            down(Down::Lost("connection failed"));
            return End::Down;
        };
        let (hold, restartable, greet) = (neg.hold, neg.gr.is_some(), before.is_some());
        let (mut read, slow, at, more) = before.unwrap_or_default();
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
        let (r, w) = s.into_split();
        let alive = Arc::new(Alive { start: Instant::now(), last: AtomicU64::new(0), busy: AtomicBool::new(false) });
        let (park, parked) = watch::channel(false);
        let n = read.len();
        // With room behind it. Grows to READ_BUF only while the peer sends that much at once.
        read.resize((2 * n).max(max.min(8192)), 0);
        let reader = Reader {
            r,
            buf: read,
            n,
            slow,
            park: parked.clone(),
            name: self.name(),
            peer: self.peer,
            epoch,
            ctx,
            families,
            addpath: neg.addpath_rx,
            max,
            stats: self.stats.clone(),
            engine: self.engine.clone(),
            alive: alive.clone(),
            rtt_limit: self.conf.shutdown_rtt,
            dynamic: neg.dynamic,
        };
        let ka = match (self.conf.keepalive, hold) {
            (_, 0) | (0, _) => None,
            (k, h) => Some(Duration::from_secs((k as u64).min(h as u64 / 3).max(1))),
        };
        let (close_tx, close_rx) = oneshot::channel::<Notification>();
        let writer = Writer {
            w,
            rx: out,
            first: VecDeque::new(),
            at: at + more.map_or(0, written),
            told: None,
            scratch: vec![],
            close: Some(close_rx),
            park: parked,
            queued,
            keepalive: ka,
            greet,
            hold,
            stats: self.stats.clone(),
            engine: self.engine.clone(),
            name: self.name(),
        };
        let mut rd = tokio::spawn(reader.run());
        let mut wr = tokio::spawn(writer.run());
        let mut close_tx = Some(close_tx);
        let limit = Duration::from_secs(hold as u64);
        let mut again: Option<Fut> = None;
        // If the session ends instead, the engine has to know that first.
        let mut resting;
        let said = |why: &Down| if let Down::Sent(n) | Down::Shutdown(n) = why { Some(n.clone()) } else { None };
        let (why, notify, end) = loop {
            let idle = alive.idle();
            let wake = if hold == 0 { Duration::from_secs(3600) } else { limit.saturating_sub(idle) + Duration::from_millis(10) };
            tokio::select! {
                r = &mut rd => {
                    let why = ended(r);
                    let n = said(&why);
                    break (why, n, End::Down);
                }
                r = &mut wr => {
                    // The engine closed the session, or writing failed.
                    let why = ended(r);
                    let end = if matches!(why, Down::Sent(_)) { self.wait_stop(rx).await } else { End::Down };
                    break (why, None, end);
                }
                c = rx.recv() => match c {
                    Some(Cmd::Stop(n)) => break (Down::Sent(n.clone()), Some(n), End::Stopped),
                    None => {
                        // The engine has ended. What it sent last is still to be written, above
                        // all the reason: without it the neighbour would keep our routes.
                        let last = tokio::time::timeout(Duration::from_secs(1), &mut wr).await;
                        let why = last.ok().map(ended).filter(|w| matches!(w, Down::Sent(_)));
                        break (why.unwrap_or(Down::Lost("shut down")), None, End::Stopped);
                    }
                    Some(Cmd::Conf(c)) => self.set_next(c),
                    Some(Cmd::Incoming(s)) => {
                        // Both may have waited for us: the end of this connection, and the next one.
                        if let Ok(r) = tokio::time::timeout(Duration::from_millis(100), &mut rd).await {
                            let why = ended(r);
                            let n = said(&why);
                            break (why, n, End::Again(s));
                        }
                        // RFC 4724 4.2: a restarting peer opens a new connection.
                        // It counts once a valid OPEN has arrived on it.
                        if restartable {
                            again = Some(Box::pin(self.takeover(s)));
                        } else {
                            close(s, Notification::cease(7, "")).await;
                        }
                    }
                    Some(Cmd::Step(Step::Park(done))) => {
                        self.calm.store(true, Relaxed);
                        park.send_replace(true);
                        resting = Some(done);
                        let (r, w, stop) = match self.rest(&mut rd, &mut wr, &mut resting, epoch, rx).await {
                            Ok(x) => x,
                            // Another process has the connection, and the last word.
                            Err(None) => return End::Stopped,
                            Err(Some(why)) => break (why, None, End::Down),
                        };
                        park.send_replace(false);
                        alive.touch();
                        wr = tokio::spawn(w.run());
                        match r {
                            Ok(r) => rd = tokio::spawn(r.run()),
                            Err(why) => {
                                let n = said(&why);
                                break (why, n, End::Down);
                            }
                        }
                        if let Some(n) = stop {
                            break (Down::Sent(n.clone()), Some(n), End::Stopped);
                        }
                    }
                    Some(Cmd::Step(Step::Release(_))) => return End::Stopped,
                    Some(Cmd::Step(s)) => self.calm.store(!matches!(s, Step::Resume), Relaxed),
                },
                r = async { again.as_mut().unwrap().await }, if again.is_some() => {
                    again = None;
                    self.state(5);
                    if let Ok(h) = r {
                        // The old connection may still tell why it ended.
                        let why = tokio::time::timeout(Duration::from_millis(100), &mut rd).await;
                        let why = why.ok().map(ended).filter(|w| matches!(w, Down::Received(_)));
                        break (why.unwrap_or(Down::Lost(REPLACED)), None, End::Replaced(h));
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
        down(why);
        match end {
            End::Down if self.conf.dynamic => self.stays(epoch, None, rx).await,
            End::Again(s) if self.conf.dynamic => self.stays(epoch, Some(s), rx).await,
            _ => end,
        }
    }

    /// Only the engine knows whether a dynamic neighbour is still one after its session. If
    /// not, this ends, and whoever has connected meanwhile is somebody new.
    async fn stays(&self, epoch: u32, mut again: Option<TcpStream>, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> End {
        self.state(0);
        let (reply, mut answer) = oneshot::channel();
        let _ = self.engine.send(Event::Stays { peer: self.peer, epoch, reply });
        let mut open = true;
        loop {
            tokio::select! {
                r = &mut answer, if open => {
                    if r.is_ok() {
                        return again.map_or(End::Down, End::Again);
                    }
                    // `Stop` comes.
                    open = false;
                }
                c = rx.recv() => match c {
                    Some(Cmd::Incoming(s)) => again = Some(s),
                    Some(Cmd::Conf(c)) => self.set_next(c),
                    Some(Cmd::Step(Step::Release(_))) | None => return End::Stopped,
                    Some(Cmd::Step(s)) => self.calm.store(!matches!(s, Step::Resume), Relaxed),
                    Some(Cmd::Stop(_)) => {
                        if let Some((s, from)) = again.and_then(|s| s.peer_addr().ok().map(|a| (s, a))) {
                            let _ = self.back.send(Accepted { vrf: self.sess.vrf.clone(), from, s, asked: false });
                        }
                        return End::Stopped;
                    }
                }
            }
        }
    }

    /// After the engine closed a session, its `Stop` follows right away.
    async fn wait_stop(&self, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> End {
        loop {
            match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
                Ok(Some(Cmd::Stop(_) | Cmd::Step(Step::Release(_))) | None) => return End::Stopped,
                Ok(Some(Cmd::Step(s))) => self.calm.store(!matches!(s, Step::Resume), Relaxed),
                Ok(Some(Cmd::Incoming(_) | Cmd::Conf(_))) => {}
                Err(_) => return End::Down,
            }
        }
    }

    /// Nothing is read, and nothing is sent but KEEPALIVEs, until it is clear who goes on. If it
    /// is this process: with the reader or why it has ended, the writer, and perhaps the reason to
    /// stop at once. Otherwise `None`, or why the session has ended.
    #[allow(clippy::type_complexity)]
    async fn rest(&self, rd: &mut JoinHandle<Ended<Reader>>, wr: &mut JoinHandle<Ended<Writer>>, done: &mut Option<Sender<()>>, epoch: u32, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> Result<(Result<Box<Reader>, Down>, Box<Writer>, Option<Notification>), Option<Down>> {
        let mut w = match wr.await {
            Ok(Ended::Parked(w)) => w,
            r => return Err(Some(ended(r))),
        };
        let mut reader = None;
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The writer has said nothing for up to this time already.
        let mut last = None;
        loop {
            tokio::select! {
                // It may have to wait for the engine first.
                r = &mut *rd, if reader.is_none() => {
                    reader = Some(match r {
                        Ok(Ended::Parked(r)) => r,
                        r => return Ok((Err(ended(r)), w, None)),
                    });
                    *done = None;
                }
                _ = tick.tick() => {
                    w.finish_message();
                    let due = |k| last.is_none_or(|t: Instant| t.elapsed() + tick.period() >= k);
                    if w.keepalive.is_some_and(due) && w.keep_alive() {
                        last = Some(Instant::now());
                    }
                }
                c = rx.recv() => {
                    let stop = match c {
                        Some(Cmd::Stop(n)) => Some(n),
                        // Not even a word at the end.
                        None => return Err(None),
                        Some(Cmd::Conf(c)) => {
                            self.set_next(c);
                            continue;
                        }
                        Some(Cmd::Incoming(_)) => continue,
                        Some(Cmd::Step(s)) => match (s, &reader) {
                            (Step::Resume, _) => None,
                            (Step::Release(_), _) => {
                                // Dropping it would shut the connection down for the other process, too.
                                w.w.forget();
                                return Err(None);
                            }
                            (Step::Tell(to), Some(r)) => {
                                let _ = to.send(w.tell(r, self.peer, epoch).map(|r| Told::Session(Box::new(r))));
                                continue;
                            }
                            _ => continue,
                        },
                    };
                    self.calm.store(false, Relaxed);
                    w.greet = true;
                    let r = match reader {
                        Some(r) => Ok(r),
                        None => match (&mut *rd).await {
                            Ok(Ended::Parked(r)) => Ok(r),
                            r => Err(ended(r)),
                        },
                    };
                    return Ok((r, w, stop));
                }
            }
        }
    }
}

/// The sum of the numbers that have come.
fn written(more: OwnedFd) -> usize {
    use io::Read;
    let (mut s, mut b) = (UnixStream::from(more), vec![]);
    // It ends with an error if the other process is still there.
    let _ = s.set_nonblocking(true).and_then(|()| s.read_to_end(&mut b));
    b.as_chunks().0.iter().map(|n| u32::from_ne_bytes(*n) as usize).sum()
}

/// Why a reader or writer has ended.
fn ended<T>(r: Result<Ended<T>, tokio::task::JoinError>) -> Down {
    match r {
        Ok(Ended::Down(why)) => why,
        _ => Down::Lost("internal error"),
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

/// Until somebody else might read or write.
async fn parked(p: &mut watch::Receiver<bool>) {
    if p.wait_for(|p| *p).await.is_err() {
        std::future::pending::<()>().await;
    }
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
    r: OwnedReadHalf,
    /// The beginning of a message, `n` octets.
    buf: Vec<u8>,
    n: usize,
    /// How often the round trip time was too long.
    slow: u32,
    /// Stop reading while this is set.
    park: watch::Receiver<bool>,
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
    async fn run(mut self) -> Ended<Reader> {
        match self.read().await {
            Some(why) => Ended::Down(why),
            None => Ended::Parked(Box::new(self)),
        }
    }

    /// `None`: parked.
    async fn read(&mut self) -> Option<Down> {
        let sem = Arc::new(Semaphore::new(IN_FLIGHT));
        // Messages may be left in the buffer.
        let mut left = false;
        loop {
            if !std::mem::take(&mut left) {
                let r = tokio::select! {
                    biased;
                    () = parked(&mut self.park) => return None,
                    r = self.r.read(&mut self.buf[self.n..]) => r,
                };
                match r {
                    Ok(0) => return Some(Down::Lost("connection closed by peer")),
                    Ok(k) => self.n += k,
                    Err(_) => return Some(Down::Lost("connection failed")),
                }
            }
            let Reader { buf, slow, .. } = self;
            let mut n = self.n;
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
                        let (rtt, mss) = tcp_state(self.r.as_ref());
                        self.stats.rtt.store(rtt, Relaxed);
                        self.stats.mss.store(mss, Relaxed);
                        match self.rtt_limit {
                            Some((max, times)) if rtt > max => {
                                *slow += 1;
                                if *slow > times as u32 {
                                    let why = format!("shutdown due to high round-trip-time ({rtt}ms > {max}ms, hit {slow} times)");
                                    fail = Some(Down::Shutdown(Notification::cease(2, &why)));
                                }
                            }
                            _ => *slow = slow.saturating_sub(1),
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
                                let _ = self.engine.send(Event::Orf { peer: self.peer, epoch: self.epoch, family: f, entries, defer: m[23] == wire::ORF_DEFER });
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
                *buf = vec![0; 8192];
            }
            self.n = n;
            if !b.runs.is_empty() || b.errors > 0 {
                b.nlri.shrink_to_fit();
                self.alive.busy.store(true, Relaxed);
                let permit = sem.clone().acquire_owned().await.ok();
                self.alive.touch();
                self.alive.busy.store(false, Relaxed);
                if self.engine.send(Event::Updates { peer: self.peer, epoch: self.epoch, batch: b, permit }).is_err() {
                    return Some(Down::Lost("shutting down"));
                }
            }
            if let Some(f) = fail {
                return Some(f);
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

/// Round trip time in milliseconds, and size of the segments that are sent.
fn tcp_state(s: &TcpStream) -> (u32, u32) {
    sys::tcp_rtt_mss(s).map_or((0, 0), |(us, mss)| (us / 1000, mss))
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

/// The sending side of a session.
struct Writer {
    w: OwnedWriteHalf,
    rx: mpsc::UnboundedReceiver<Out>,
    /// Taken from there already.
    first: VecDeque<Out>,
    /// How much of the first one has been written.
    at: usize,
    /// Gets what is written of it by [`Writer::finish_message`]: see `more` of [`Resting`].
    told: Option<UnixStream>,
    /// The first one with our next hop, if it has places for that.
    scratch: Vec<u8>,
    close: Option<oneshot::Receiver<Notification>>,
    /// Stop writing while this is set.
    park: watch::Receiver<bool>,
    queued: Arc<AtomicUsize>,
    keepalive: Option<Duration>,
    /// Begin with a KEEPALIVE.
    greet: bool,
    hold: u16,
    stats: Arc<Stats>,
    engine: Sender<Event>,
    name: String,
}

/// The octets of the first one; `scratch` is for `next_hops`.
fn octets<'a>(first: &'a VecDeque<Out>, scratch: &'a [u8]) -> &'a [u8] {
    match first.front() {
        Some(Out::Own(v)) => v,
        Some(Out::Shared(p, ..)) if p.nh_offsets.is_empty() => &p.data,
        Some(Out::Shared(..)) => scratch,
        Some(Out::Close(_)) | None => &[],
    }
}

fn next_hops(o: &Out, scratch: &mut Vec<u8>) {
    let Out::Shared(p, patch, _) = o else { return };
    if !p.nh_offsets.is_empty() {
        scratch.clear();
        scratch.extend_from_slice(&p.data);
        for &o in &p.nh_offsets {
            scratch[o as usize..o as usize + patch.len()].copy_from_slice(patch);
        }
    }
}

impl Writer {
    async fn run(mut self) -> Ended<Writer> {
        match self.write().await {
            Some(why) => Ended::Down(why),
            None => Ended::Parked(Box::new(self)),
        }
    }

    /// `None`: parked.
    async fn write(&mut self) -> Option<Down> {
        if self.at > 0 {
            // Somebody has begun with it.
            self.first.extend(self.rx.try_recv().ok().filter(|_| self.first.is_empty()));
            if let Some(o) = self.first.front() {
                next_hops(o, &mut self.scratch);
                if let Some(why) = self.write_first().await {
                    return Some(why);
                }
            }
        }
        let every = self.keepalive.unwrap_or(Duration::from_secs(3600));
        let start = tokio::time::Instant::now() + if std::mem::take(&mut self.greet) { Duration::ZERO } else { every };
        let mut tick = tokio::time::interval_at(start, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = parked(&mut self.park) => return None,
                n = async { self.close.as_mut().unwrap().await }, if self.close.is_some() => {
                    self.close = None;
                    if let Ok(n) = n {
                        return Some(self.say_goodbye(n).await);
                    }
                }
                _ = tick.tick(), if self.keepalive.is_some() => {
                    if self.w.write_all(&wire::keepalive()).await.is_err() {
                        return Some(Down::Lost("connection failed"));
                    }
                    self.sent_keepalive();
                }
                o = self.rx.recv(), if self.first.is_empty() => match o {
                    Some(o) => self.first.push_back(o),
                    // The engine dropped the session; the main task decides.
                    None => return Some(Down::Lost("session dropped")),
                },
                () = std::future::ready(()), if !self.first.is_empty() => {}
            }
            let Some(o) = self.first.front() else { continue };
            match o {
                Out::Close(n) => {
                    let n = n.clone();
                    return Some(self.say_goodbye(n).await);
                }
                o if o.is_void() => {
                    self.done_with_first();
                    continue;
                }
                Out::Own(v) => self.stats.sent(v.get(18).copied().unwrap_or(0), 1),
                Out::Shared(p, ..) => self.stats.sent(wire::MSG_UPDATE, p.messages as u64),
            }
            next_hops(o, &mut self.scratch);
            if let Some(why) = self.write_first().await {
                return Some(why);
            }
        }
    }

    async fn say_goodbye(&mut self, n: Notification) -> Down {
        let _ = self.w.write_all(&n.encode()).await;
        self.stats.sent(wire::MSG_NOTIFICATION, 1);
        let _ = self.w.shutdown().await;
        Down::Sent(n)
    }

    fn sent_keepalive(&self) {
        self.stats.sent(wire::MSG_KEEPALIVE, 1);
        dbg_peer!(debug::KEEPALIVE, self.name, "{} sending KEEPALIVE", self.name);
    }

    /// Write the first one, as far as possible before we are parked. Returns why the session is
    /// down, if it is.
    async fn write_first(&mut self) -> Option<Down> {
        // RFC 9687: give up on a peer that stops reading.
        let limit = Duration::from_secs(if self.hold == 0 { 3600 } else { (self.hold as u64 * 2).max(480) });
        let until = tokio::time::Instant::now() + limit;
        let data = octets(&self.first, &self.scratch);
        while self.at < data.len() {
            let r = tokio::select! {
                biased;
                () = parked(&mut self.park) => return None,
                r = tokio::time::timeout_at(until, self.w.write(&data[self.at..])) => r,
            };
            match r {
                Ok(Ok(n)) if n > 0 => self.at += n,
                Ok(_) => return Some(Down::Lost("connection failed")),
                Err(_) => return Some(Down::Sent(Notification::new(8, 0))),
            }
        }
        self.done_with_first();
        None
    }

    fn done_with_first(&mut self) {
        self.at = 0;
        let len = match self.first.pop_front() {
            Some(Out::Own(v)) => v.len(),
            Some(Out::Shared(p, ..)) => p.data.len(),
            Some(Out::Close(_)) | None => 0,
        };
        let left = sent(&self.queued, &self.engine, len);
        if left == 0 && self.scratch.capacity() > 64 << 10 {
            self.scratch = vec![];
        }
    }

    // ---- while parked ----

    /// How much of a message that has been begun is missing.
    fn missing(&self) -> usize {
        let (data, mut end) = (octets(&self.first, &self.scratch), 0);
        while end < self.at {
            end += data.get(end + 16..end + 18).map_or(data.len(), |l| u16::from_be_bytes([l[0], l[1]]) as usize);
        }
        end.min(data.len()) - self.at.min(data.len())
    }

    /// Write the rest of it, as far as the neighbour takes it.
    fn finish_message(&mut self) {
        use io::Write;
        loop {
            let n = self.missing();
            let data = octets(&self.first, &self.scratch);
            if n == 0 {
                if self.at > 0 && self.at == data.len() {
                    self.done_with_first();
                }
                return;
            }
            match self.w.try_write(&data[self.at..self.at + n]) {
                Ok(k) if k > 0 => {
                    self.at += k;
                    let _ = self.told.as_mut().map(|t| t.write_all(&(k as u32).to_ne_bytes()));
                }
                _ => return,
            }
        }
    }

    /// Only if it goes out as a whole for sure: another process knows how far we are.
    fn keep_alive(&mut self) -> bool {
        let ok = self.missing() == 0 && sys::tcp_all_arrived(self.w.as_ref()).unwrap_or(false) && self.w.try_write(&wire::keepalive()).is_ok();
        if ok {
            self.sent_keepalive();
        }
        ok
    }

    /// All that another process has to know of this session.
    fn tell(&mut self, r: &Reader, peer: u16, epoch: u32) -> io::Result<Resting> {
        while let Ok(o) = self.rx.try_recv() {
            self.first.push_back(o);
        }
        let fd = self.w.as_ref().as_fd().try_clone_to_owned()?;
        let mut more = None;
        if self.missing() > 0 {
            let (a, b) = UnixStream::pair()?;
            (self.told, more) = (Some(a), Some(b.into()));
        }
        Ok(Resting { peer, epoch, fd, read: r.buf[..r.n].to_vec(), slow: r.slow, queue: self.first.iter().cloned().collect(), at: self.at, more })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In a VRF it listens anew after each change of the configuration.
    #[tokio::test(flavor = "multi_thread")]
    async fn listening_again() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (ctl, rx) = mpsc::unbounded_channel();
        tokio::spawn(supervise(rx, crossbeam_channel::unbounded().0, Options { port, listen: vec![Ipv4Addr::LOCALHOST.into()] }));
        for _ in 0..4 {
            ctl.send(Ctl::Listen { vrf: Some("lo".into()), on: true }).unwrap();
            let (tell, told) = crossbeam_channel::unbounded();
            ctl.send(Ctl::Rest(Step::Tell(tell))).unwrap();
            assert!(matches!(told.recv(), Ok(Ok(Told::Listener(..)))));
            ctl.send(Ctl::Rest(Step::Resume)).unwrap();
        }
    }
}
