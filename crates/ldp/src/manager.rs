//! Owns the sockets and connects the engine to the rest of the router.

use crate::config::Config;
use crate::engine::{Conn, Ldp, Out};
use crate::packet::PORT;
use filter::Filters;
use ldp_api::{Asking, LdpSync, RemoteLabels, Tunnel, TunnelSink};
use module_api::handover::{self, bytes, time};
use module_api::{
    debug, warn, CmdError, Command, ConfigLine, Context, Section, Stop, Subscription,
};
use proto_rt::ifaces::{ipv4_of, link_local_of};
use proto_rt::{Handle, Lazy, Protocol, SendOpt, Sock, Timers, Watch};
use rib_api::{LabelAction, Prefix, Proto, RibClient, RibEvent, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsFd;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

const GROUPS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(224, 0, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2)),
];
/// How long the other side has to hear of the end of a connection, for which there may have
/// to be a new route first. Later it has noticed by itself.
const LINGER: Duration = Duration::from_secs(180);
/// Packets or pieces of a stream read before others get a turn.
const BURST: usize = 64;
/// How long a new process that has taken over goes on with what IGPs wanted from the old one.
/// They ask again as soon as they have noticed.
const WANTS: Duration = Duration::from_secs(30);

type SyncSink = Arc<dyn Fn(u32, bool) + Send + Sync>;

/// Tells IGPs about the state of interfaces and about labels.
#[derive(Default)]
pub struct SyncHub(Mutex<SyncState>);
#[derive(Default)]
struct SyncState {
    up: BTreeSet<u32>,
    sinks: BTreeMap<u64, SyncSink>,
    next: u64,
    /// Who wants labels of distant routers, and which.
    asking: BTreeMap<u64, (TunnelSink, BTreeSet<Tunnel>)>,
    labels: BTreeMap<Tunnel, RemoteLabels>,
    /// There is a manager that has it.
    in_use: bool,
}
/// In `asking`: nobody, but see [`WANTS`].
const BEFORE: u64 = 0;
struct SyncWatch(Weak<SyncHub>, u64);

impl SyncHub {
    fn lock(&self) -> MutexGuard<'_, SyncState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn set(&self, ifindex: u32, up: bool) {
        let mut s = self.lock();
        if up {
            s.up.insert(ifindex)
        } else {
            s.up.remove(&ifindex)
        };
        s.sinks.values().for_each(|f| f(ifindex, up));
    }
    fn set_labels(&self, t: Tunnel, l: Option<RemoteLabels>) {
        let mut s = self.lock();
        match &l {
            Some(l) => drop(s.labels.insert(t, l.clone())),
            None => drop(s.labels.remove(&t)),
        }
        for (sink, _) in s.asking.values().filter(|a| a.1.contains(&t)) {
            sink(t, l.clone());
        }
    }
    /// All tunnels that somebody wants.
    fn wanted(&self) -> BTreeSet<Tunnel> {
        let mut s = self.lock();
        let all: BTreeSet<Tunnel> = s.asking.values().flat_map(|a| &a.1).copied().collect();
        s.labels.retain(|t, _| all.contains(t));
        all
    }
    /// Have what the hub of the old process had.
    fn adopt(&self, ldp: &Ldp) {
        let mut s = self.lock();
        s.up = ldp.syncs.iter().filter(|s| s.1.up).map(|s| *s.0).collect();
        s.labels.clone_from(ldp.remote.told());
        s.asking.insert(BEFORE, (Box::new(|_, _| ()), ldp.remote.wanted().clone()));
    }
}
impl Drop for SyncWatch {
    fn drop(&mut self) {
        if let Some(h) = self.0.upgrade() {
            h.lock().sinks.remove(&self.1);
        }
    }
}

struct SyncService(Arc<SyncHub>, Weak<Lazy<Manager>>);

impl SyncService {
    /// Have the manager look at what is wanted, if it is there already.
    fn wake(l: &Weak<Lazy<Manager>>) {
        if let Some(h) = l.upgrade().and_then(|l| l.running()) {
            h.send(Input::Wanted);
        }
    }
}

struct Client(Weak<SyncHub>, u64, Weak<Lazy<Manager>>);

impl Asking for Client {
    fn want(&self, all: BTreeSet<Tunnel>) {
        let Some(h) = self.0.upgrade() else { return };
        {
            let mut g = h.lock();
            let s = &mut *g;
            let Some((sink, old)) = s.asking.get_mut(&self.1) else { return };
            for t in all.difference(old) {
                sink(*t, s.labels.get(t).cloned());
            }
            *old = all;
        }
        SyncService::wake(&self.2);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(h) = self.0.upgrade() {
            h.lock().asking.remove(&self.1);
            SyncService::wake(&self.2);
        }
    }
}

impl LdpSync for SyncService {
    fn watch(&self, sink: Box<dyn Fn(u32, bool) + Send + Sync>) -> Box<dyn Send + Sync> {
        let mut s = self.0.lock();
        s.up.iter().for_each(|i| sink(*i, true));
        s.next += 1;
        let id = s.next;
        s.sinks.insert(id, sink.into());
        Box::new(SyncWatch(Arc::downgrade(&self.0), id))
    }

    fn remote_labels(&self, sink: TunnelSink) -> Box<dyn Asking> {
        let mut s = self.0.lock();
        s.next += 1;
        let id = s.next;
        s.asking.insert(id, (sink, BTreeSet::new()));
        Box::new(Client(Arc::downgrade(&self.0), id, self.1.clone()))
    }
}

pub enum Input {
    /// An IGP wants other labels.
    Wanted,
    /// Give this one the hub.
    Hub(Sender<Arc<SyncHub>>),
}

struct Stream {
    sock: Sock,
    connecting: bool,
    /// Something has been sent, so the other side has to hear of the end.
    used: bool,
    /// Still to be sent.
    backlog: Vec<u8>,
    closing: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Hello(bool),
    Listen(bool),
    Conn(Conn),
}

/// The sockets of an address family.
struct Family {
    udp: Sock,
    tcp: Sock,
    tokens: [u64; 2],
    joined: BTreeSet<u32>,
}

// What a new process gets, in records of these kinds:
//
// * "since": when LDP was started, a point of time for SNMP.
// * "ldp": the engine, [`Ldp`].
// * "label", for each prefix: the prefix and its `Binding`.
// * "family": the sockets of an address family, the one for hellos and the one that listens.
// * "stream": a connection.
//
// Passwords are not among them, they are in the configuration.

#[derive(Serialize, Deserialize)]
struct Since(#[serde(with = "time")] Instant);

#[derive(Serialize, Deserialize)]
struct FamilyRecord {
    v6: bool,
    joined: BTreeSet<u32>,
}

#[derive(Serialize, Deserialize)]
struct StreamRecord {
    conn: Conn,
    v6: bool,
    connecting: bool,
    #[serde(with = "bytes")]
    backlog: Vec<u8>,
    closing: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Timer {
    Linger(Conn),
    Reopen,
    Wants,
}

pub struct Manager {
    ldp: Ldp,
    /// The old process works still: `ldp` only takes note of what the RIB says.
    waits: bool,
    /// After `adopt`: that `ldp`, until the RIB has said all that the old process knew.
    own: Option<Ldp>,
    conf: Config,
    filters: Filters,
    rib: Arc<dyn RibClient>,
    subscribed: bool,
    /// Since when something from the RIB has to be looked at.
    dirty: Option<Instant>,
    families: [Option<Family>; 2],
    keys: BTreeMap<IpAddr, String>,
    /// Neighbors whose password the kernel does not check: it did not take it.
    unchecked: BTreeSet<IpAddr>,
    streams: BTreeMap<Conn, Stream>,
    tokens: HashMap<u64, Token>,
    next_token: u64,
    timers: Timers<Timer>,
    hub: Arc<SyncHub>,
    start: Instant,
}

const COMMANDS: &[Command] = {
    use Section::*;
    const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
        Command::config(s, syntax, help)
    }
    const fn x(syntax: &'static str, help: &'static str) -> Command {
        Command::exec(syntax, help)
    }
    &[
        c(Top, "mpls ldp", "Label Distribution Protocol"),
        c(Top, "l2vpn NAME type vpls", "Layer 2 VPN"),
        c(Top, "debug mpls ldp <discovery hello <recv|sent>|errors|event|labels|sync|zebra|messages <recv|sent> [all]>", "Log LDP activity"),
        c(Ldp, "router-id A.B.C.D", "LSR id"),
        c(Ldp, "address-family <ipv4|ipv6>", "Settings of an address family"),
        c(Ldp, "discovery <hello|targeted-hello> <holdtime|interval> (1-65535)", "Hello timers"),
        c(Ldp, "dual-stack transport-connection prefer ipv4", "Family of sessions with dual-stack neighbors"),
        c(Ldp, "dual-stack cisco-interop", "Send the dual-stack capability as older Cisco routers do"),
        c(Ldp, "neighbor A.B.C.D password PASSWORD", "TCP MD5 signatures"),
        c(Ldp, "neighbor A.B.C.D session holdtime (15-65535)", "Session hold time"),
        c(Ldp, "neighbor A.B.C.D ttl-security <disable|hops (1-254)>", "Generalized TTL security"),
        c(Ldp, "ordered-control", "Advertise labels only once the next hop has"),
        c(Ldp, "wait-for-sync (1-10000)", "Time for the exchange of labels before the IGP is told"),
        c(Ldp, "install allow-broken-lsps", "Forward without a label if the next hop has none"),
        c(LdpAf, "discovery <hello|targeted-hello> <holdtime|interval> (1-65535)", "Hello timers"),
        c(LdpAf, "discovery targeted-hello accept [from NAME]", "Answer targeted hellos"),
        c(LdpAf, "discovery transport-address <A.B.C.D|X:X::X:X>", "Address for sessions"),
        c(LdpAf, "label local advertise [to NAME] [for NAME]", "Restrict outgoing labels"),
        c(LdpAf, "label local advertise explicit-null [for NAME]", "Ask for a label up to this router"),
        c(LdpAf, "label local allocate <host-routes|for NAME>", "Restrict the prefixes that get labels"),
        c(LdpAf, "label remote accept [from NAME] [for NAME]", "Restrict incoming labels"),
        c(LdpAf, "ttl-security disable", "No generalized TTL security"),
        c(LdpAf, "session holdtime (15-65535)", "Session hold time"),
        c(LdpAf, "neighbor <A.B.C.D|X:X::X:X> targeted", "Session with a distant neighbor"),
        c(LdpAf, "interface IFNAME", "Run LDP on an interface"),
        c(LdpInterface, "discovery hello <holdtime|interval> (1-65535)", "Hello timers"),
        c(LdpInterface, "disable-establish-hello", "No additional hello when a session is set up"),
        c(L2vpn, "bridge IFNAME", "Bridge"),
        c(L2vpn, "mtu (1500-9180)", "MTU"),
        c(L2vpn, "vc type <ethernet|ethernet-tagged>", "Kind of pseudowire"),
        c(L2vpn, "member interface IFNAME", "Local interface"),
        c(L2vpn, "member pseudowire NAME", "Pseudowire"),
        c(L2vpnPw, "neighbor lsr-id A.B.C.D", "LSR id of the other end"),
        c(L2vpnPw, "neighbor address <A.B.C.D|X:X::X:X>", "Address of the other end, if it is not the LSR id"),
        c(L2vpnPw, "pw-id (1-4294967295)", "Number of the pseudowire"),
        c(L2vpnPw, "control-word <include|exclude>", "Control word in packets"),
        c(L2vpnPw, "pw-status disable", "Withdraw the label instead of sending the status"),
        x("show mpls ldp [<ipv4|ipv6>] binding [<A.B.C.D/M|X:X::X:X/M> [longer-prefixes]] [neighbor A.B.C.D] [local-label (0-1048575)] [remote-label (0-1048575)] [detail] [json]", "Labels of all prefixes"),
        x("show mpls ldp [<ipv4|ipv6>] discovery [detail] [json]", "Hello adjacencies"),
        x("show mpls ldp [<ipv4|ipv6>] interface [json]", "Interfaces"),
        x("show mpls ldp capabilities [json]", "Our capabilities"),
        x("show mpls ldp neighbor [A.B.C.D] [<detail|capabilities>] [json]", "Neighbors"),
        x("show mpls ldp igp-sync [json]", "LDP-IGP synchronization"),
        x("show l2vpn atom binding [A.B.C.D] [local-label (16-1048575)] [remote-label (16-1048575)] [json]", "Labels of pseudowires"),
        x("show l2vpn atom vc [A.B.C.D] [interface IFNAME] [vc-id (1-4294967295)] [json]", "State of pseudowires"),
        x("show debugging mpls ldp", "What is being logged"),
        x("clear mpls ldp neighbor [A.B.C.D|X:X::X:X]", "Reset sessions"),
    ]
};

impl Manager {
    fn with(rib: Arc<dyn RibClient>, hub: Arc<SyncHub>, waits: bool) -> Manager {
        Manager {
            ldp: Ldp::default(),
            waits,
            own: None,
            conf: Config::default(),
            filters: Filters::default(),
            rib,
            subscribed: false,
            dirty: None,
            families: [None, None],
            keys: BTreeMap::new(),
            unchecked: BTreeSet::new(),
            streams: BTreeMap::new(),
            tokens: HashMap::new(),
            next_token: 0,
            timers: Timers::default(),
            start: Instant::now(),
            hub,
        }
    }

    fn token(&mut self, t: Token) -> u64 {
        self.next_token += 1;
        self.tokens.insert(self.next_token, t);
        self.next_token
    }

    fn open(&mut self, v6: bool) -> io::Result<Family> {
        let ttl = if v6 { 255 } else { 1 };
        let udp = Sock::udp(v6)?
            .reuse()?
            .ttl(ttl)?
            .multicast_loop(false)?
            .control_traffic()?
            .port(PORT)?;
        // Targeted hellos have further to go.
        udp.unicast_ttl(255)?;
        let tcp = Sock::tcp(v6)?.reuse()?.control_traffic()?.port(PORT)?;
        tcp.unicast_ttl(255)?;
        for (a, k) in self.keys.iter().filter(|k| k.0.is_ipv6() == v6) {
            tcp.tcp_md5(*a, k)?;
        }
        tcp.listen()?;
        let tokens = [self.token(Token::Hello(v6)), self.token(Token::Listen(v6))];
        Ok(Family {
            udp,
            tcp,
            tokens,
            joined: BTreeSet::new(),
        })
    }

    /// Have the sockets that are needed, joined to the right links.
    fn sockets(&mut self, now: Instant) {
        for v6 in [false, true] {
            let used = self.conf.enabled && self.conf.af[v6 as usize].enabled;
            if !used {
                if let Some(f) = self.families[v6 as usize].take() {
                    self.tokens.retain(|t, _| !f.tokens.contains(t));
                }
                continue;
            }
            if self.families[v6 as usize].is_none() {
                match self.open(v6) {
                    Ok(f) => self.families[v6 as usize] = Some(f),
                    Err(e) => {
                        warn!("ldp: port {PORT}: {e}; trying again");
                        self.timers
                            .set(Timer::Reopen, now + Duration::from_secs(10));
                        continue;
                    }
                }
            }
            let f = self.families[v6 as usize].as_mut().unwrap();
            let want: BTreeSet<u32> = self
                .ldp
                .links
                .keys()
                .filter(|l| l.1 == v6)
                .map(|l| l.0)
                .collect();
            for i in f.joined.difference(&want) {
                let _ = f.udp.leave(GROUPS[v6 as usize], *i);
            }
            let mut joined = BTreeSet::new();
            for i in want {
                match f.udp.join(GROUPS[v6 as usize], i) {
                    Ok(()) => drop(joined.insert(i)),
                    Err(e) => warn!("ldp: {}: {e}", self.ldp.ifaces.name(i)),
                }
            }
            f.joined = joined;
        }
    }

    /// Do what follows from the news of the RIB.
    fn settle(&mut self, now: Instant) {
        if self.dirty.take().is_some() {
            self.ldp.interfaces_changed(now);
            self.sockets(now);
        }
    }

    fn subscribe(&mut self, now: Instant) {
        if self.subscribed == self.conf.enabled {
            return;
        }
        self.subscribed = self.conf.enabled;
        let redistribute = if self.subscribed {
            Proto::ALL
                .into_iter()
                .filter(|p| !matches!(p, Proto::Bgp | Proto::Ldp | Proto::Nhrp | Proto::SrTe))
                .collect()
        } else {
            self.ldp.forget_routes(now);
            self.own.iter_mut().for_each(|o| o.forget_routes(now));
            vec![]
        };
        let s = rib_api::Subscription {
            interfaces: true,
            vrfs: true,
            redistribute,
            ..Default::default()
        };
        let _ = self.rib.subscribe(s);
    }

    /// Carry out what the engine wants.
    fn act(&mut self, now: Instant) {
        let mut labels: Vec<(u32, Option<LabelAction>)> = vec![];
        while !self.ldp.out.is_empty() {
            for o in std::mem::take(&mut self.ldp.out) {
                match o {
                    Out::Label(l, a) => labels.push((l, a)),
                    o => self.one(o, now),
                }
            }
        }
        if !labels.is_empty() {
            let _ = self.rib.set_labels(labels);
        }
    }

    fn one(&mut self, o: Out, now: Instant) {
        match o {
            Out::Label(l, a) => drop(self.rib.set_label(l, a)),
            Out::Fec(p, l) => drop(self.rib.set_fec(p, l)),
            Out::AllocateLabels(n) => drop(self.rib.allocate_labels(n)),
            Out::Sync { ifindex, up } => self.hub.set(ifindex, up),
            Out::Remote(t, l) => self.hub.set_labels(t, l),
            Out::LinkHello { ifindex, v6, data } => {
                let Some(f) = &self.families[v6 as usize] else {
                    return;
                };
                let i = self.ldp.ifaces.get(ifindex);
                let src = i.and_then(|i| {
                    if v6 {
                        link_local_of(i).map(IpAddr::V6)
                    } else {
                        ipv4_of(i).next().map(|a| a.0.into())
                    }
                });
                let ttl = Some(if v6 { 255 } else { 1 });
                let r = f.udp.send(
                    &data,
                    SocketAddr::new(GROUPS[v6 as usize], PORT),
                    SendOpt { src, ifindex, ttl },
                );
                self.hello_sent(r, &self.ldp.ifaces.name(ifindex));
            }
            Out::TargetedHello { src, dst, data } => {
                let Some(f) = &self.families[dst.is_ipv6() as usize] else {
                    return;
                };
                let r = f.udp.send(
                    &data,
                    SocketAddr::new(dst, PORT),
                    SendOpt {
                        src: Some(src),
                        ..Default::default()
                    },
                );
                self.hello_sent(r, &dst.to_string());
            }
            Out::Key { peer, key } => {
                let k = key.clone().unwrap_or_default();
                self.unchecked.remove(&peer);
                if let Some(f) = &self.families[peer.is_ipv6() as usize] {
                    if let Err(e) = f.tcp.tcp_md5(peer, &k) {
                        warn!("ldp: password for {peer}: {e}{}", if k.is_empty() { "" } else { "; its connections are refused" });
                        if !k.is_empty() {
                            self.unchecked.insert(peer);
                        }
                    }
                }
                match key {
                    Some(k) => drop(self.keys.insert(peer, k)),
                    None => drop(self.keys.remove(&peer)),
                }
            }
            Out::Connect {
                conn,
                local,
                remote,
                scope,
                key,
            } => match connect(local, remote, scope, key) {
                Ok(sock) => self.add(conn, sock, true),
                Err(e) => {
                    debug!("ldp: connecting to {remote}: {e}");
                    self.ldp.closed(conn, now);
                }
            },
            Out::MinTtl { conn, ttl } => {
                if let Some(s) = self.streams.get(&conn) {
                    if let Err(e) = s.sock.min_ttl(ttl) {
                        warn!("ldp: TTL security: {e}");
                    }
                }
            }
            Out::Send { conn, data } => {
                if let Some(s) = self.streams.get_mut(&conn) {
                    s.backlog.extend(data);
                    s.used = true;
                    self.write(conn, now);
                }
            }
            Out::Close(conn) => {
                if let Some(s) = self.streams.get_mut(&conn) {
                    s.closing = true;
                    if s.connecting || !s.used {
                        self.remove(conn);
                    } else {
                        self.timers.set(Timer::Linger(conn), now + LINGER);
                        self.write(conn, now);
                    }
                }
            }
        }
    }

    fn hello_sent(&self, r: io::Result<()>, to: &str) {
        if self.ldp.debug.contains("discovery hello sent") {
            match r {
                Ok(()) => debug!("ldp: hello sent to {to}"),
                Err(e) => debug!("ldp: hello to {to}: {e}"),
            }
        }
    }

    fn add(&mut self, conn: Conn, sock: Sock, connecting: bool) {
        self.streams.insert(
            conn,
            Stream {
                sock,
                connecting,
                used: false,
                backlog: vec![],
                closing: false,
            },
        );
        self.tokens.insert(conn_token(conn), Token::Conn(conn));
    }

    fn remove(&mut self, conn: Conn) {
        self.streams.remove(&conn);
        self.tokens.remove(&conn_token(conn));
        self.timers.cancel(&Timer::Linger(conn));
    }

    fn lost(&mut self, conn: Conn, now: Instant) {
        self.remove(conn);
        self.ldp.closed(conn, now);
    }

    fn write(&mut self, conn: Conn, now: Instant) {
        let Some(s) = self.streams.get_mut(&conn).filter(|s| !s.connecting) else {
            return;
        };
        while !s.backlog.is_empty() {
            match s.sock.write(&s.backlog) {
                Ok(0) => return,
                Ok(n) => drop(s.backlog.drain(..n)),
                Err(_) => return self.lost(conn, now),
            }
        }
        if s.closing {
            // Not closed before the other side does so: if it still sends something, the system
            // answers a closed connection with a reset, which TTL security keeps from it.
            s.sock.end_of_data();
        }
    }

    fn write_down(&self, to: &mut handover::Out) -> io::Result<()> {
        to.put("since", &Since(self.start))?;
        to.put("ldp", &self.ldp)?;
        for b in self.ldp.bindings() {
            to.put("label", &b)?;
        }
        for f in self.families.iter().flatten() {
            let r = FamilyRecord { v6: f.udp.is_ipv6(), joined: f.joined.clone() };
            to.put_with("family", &r, &[f.udp.as_fd(), f.tcp.as_fd()])?;
        }
        for (conn, s) in &self.streams {
            let r = StreamRecord {
                conn: *conn,
                v6: s.sock.is_ipv6(),
                connecting: s.connecting,
                backlog: s.backlog.clone(),
                closing: s.closing,
            };
            to.put_with("stream", &r, &[s.sock.as_fd()])?;
        }
        Ok(())
    }

    fn take_over(&mut self, from: &mut handover::In, now: Instant) -> io::Result<()> {
        let bad = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
        let (mut ldp, mut labels) = (None::<Ldp>, BTreeMap::new());
        while let Some(mut r) = from.next()? {
            match r.kind() {
                "since" => self.start = r.get::<Since>()?.0,
                "ldp" => ldp = Some(r.get()?),
                "label" => {
                    let (p, b): (Prefix, _) = r.get()?;
                    labels.insert(p, b);
                }
                "family" => {
                    let FamilyRecord { v6, joined } = r.get()?;
                    let tcp = Sock::from_fd(r.fd()?, v6, 0);
                    let udp = Sock::from_fd(r.fd()?, v6, 0);
                    let tokens = [self.token(Token::Hello(v6)), self.token(Token::Listen(v6))];
                    self.families[v6 as usize] = Some(Family { udp, tcp, tokens, joined });
                }
                "stream" => {
                    let s: StreamRecord = r.get()?;
                    self.add(s.conn, Sock::from_fd(r.fd()?, s.v6, 0), s.connecting);
                    let new = self.streams.get_mut(&s.conn).expect("just added");
                    (new.backlog, new.closing, new.used) = (s.backlog, s.closing, true);
                    if s.closing {
                        self.timers.set(Timer::Linger(s.conn), now + LINGER);
                    }
                }
                _ => r.unknown()?,
            }
        }
        let mut ldp = ldp.ok_or_else(|| bad("the state of LDP is missing".into()))?;
        ldp.lib.map = labels;
        if let Some(c) = ldp.conns().find(|c| !self.streams.contains_key(c)) {
            return Err(bad(format!("connection {c} is missing")));
        }
        let own = std::mem::take(&mut self.ldp);
        ldp.debug.clone_from(&own.debug);
        (ldp.ifaces, ldp.auto_id) = (own.ifaces.clone(), own.auto_id);
        (ldp.conf, ldp.filters) = (self.conf.clone(), self.filters.clone());
        self.keys = ldp.passwords();
        (self.ldp, self.own) = (ldp, Some(own));
        Ok(())
    }

    fn stream_ready(&mut self, conn: Conn, now: Instant) {
        let Some(s) = self.streams.get_mut(&conn) else {
            return;
        };
        if s.connecting {
            let ports =
                || Ok::<_, io::Error>((s.sock.local_addr()?.port(), s.sock.peer_addr()?.port()));
            match s.sock.take_error().and_then(|_| ports()) {
                // Not decided yet.
                Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => {}
                Err(e) => {
                    debug!("ldp: connection failed: {e}");
                    self.lost(conn, now);
                }
                Ok(p) => {
                    s.connecting = false;
                    let _ = s.sock.no_delay();
                    self.ldp.connected(conn, p, now);
                }
            }
            return;
        }
        let mut buf = [0; 65536];
        for _ in 0..BURST {
            let Some(s) = self.streams.get(&conn) else {
                return;
            };
            match s.sock.read(&mut buf) {
                Ok(None) => break,
                Ok(Some(n)) if n > 0 => {
                    if !s.closing {
                        self.ldp.received(conn, &buf[..n], now);
                        self.act(now);
                    }
                }
                _ => return self.lost(conn, now),
            }
        }
        self.write(conn, now);
    }
}

fn conn_token(c: Conn) -> u64 {
    c | 1 << 63
}

fn connect(local: IpAddr, remote: IpAddr, scope: u32, key: Option<String>) -> io::Result<Sock> {
    let s = Sock::tcp(remote.is_ipv6())?
        .control_traffic()?
        .bind(SocketAddr::new(local, 0))?;
    s.unicast_ttl(255)?;
    if let Some(k) = key {
        s.tcp_md5(remote, &k)?;
    }
    s.connect(match remote {
        IpAddr::V6(a) => SocketAddrV6::new(a, PORT, 0, scope).into(),
        a => SocketAddr::new(a, PORT),
    })?;
    Ok(s)
}

impl Protocol for Manager {
    type Input = Input;
    const NAME: &'static str = "ldp";
    const COMMANDS: &'static [Command] = COMMANDS;
    const MIB: Option<&'static [u32]> = Some(crate::mib::ROOT);
    const HANDOVER: u32 = 1;

    fn mib(&self, now: Instant, o: &mut proto_rt::mib::Objects) {
        self.ldp.mib(self.start, now, o);
    }

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || l.line.starts_with("debug mpls ldp ")
    }
    fn runs(l: &ConfigLine) -> bool {
        matches!(l.top()[..], ["mpls", "ldp"] | ["l2vpn", ..])
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        // The same as with an empty configuration.
        match line {
            "show debugging" | "show debugging mpls ldp" => Err(CmdError::Unknown),
            l if l.starts_with("clear mpls ldp neighbor") => Ok(String::new()),
            l => Ldp::default().show(l, Instant::now()),
        }
    }

    fn on_start(ctx: &Context, me: &Arc<Lazy<Self>>) -> Vec<Subscription> {
        // The manager is there first if it has taken over: then the hub knows everything.
        let there = me.running().and_then(|h| {
            let (tx, rx) = channel();
            h.send(Input::Hub(tx));
            rx.recv().ok()
        });
        let hub = there.unwrap_or_default();
        vec![
            ctx.services().provide::<SyncHub>(hub.clone()),
            ctx.services()
                .provide::<dyn LdpSync>(Arc::new(SyncService(hub, Arc::downgrade(me)))),
        ]
    }

    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Manager> {
        let rib = ctx
            .connect_rib(Proto::Ldp, me.rib_sink())
            .map_err(io::Error::other)?;
        let s = rib_api::Subscription {
            interfaces: true,
            vrfs: true,
            ..Default::default()
        };
        rib.subscribe(s).map_err(io::Error::other)?;
        // In tests the one of the old instance is there, too.
        let new = |h: &Arc<SyncHub>| !std::mem::replace(&mut h.lock().in_use, true);
        let hub = ctx.services().get::<SyncHub>().filter(new).unwrap_or_default();
        Ok(Manager::with(rib, hub, ctx.takes_over()))
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        let ldp = self.own.as_mut().unwrap_or(&mut self.ldp);
        match ev {
            RibEvent::Redistribute { vrf, routes } if vrf == VrfId::DEFAULT && self.subscribed => {
                for r in &routes {
                    ldp.route(r.prefix, r.proto, r.route.as_ref(), now);
                }
            }
            RibEvent::Labels { start, size } => self.ldp.labels(start, size, now),
            RibEvent::LabelFailed { label, error } => {
                return warn!("ldp: label {label}: {error}");
            }
            RibEvent::Synced(_) => {
                if let Some(own) = self.own.take() {
                    self.ldp.go(own, now);
                }
            }
            ev => {
                ldp.ifaces.update(&ev);
                let default = ldp.ifaces.vrfs.get(&VrfId::DEFAULT);
                ldp.auto_id = default.and_then(|v| v.router_id);
            }
        }
        self.dirty = Some(now);
    }

    fn input(&mut self, i: Input, now: Instant) {
        match i {
            Input::Wanted => {
                self.ldp.set_remote(self.hub.wanted(), now);
                self.act(now);
            }
            Input::Hub(tx) => drop(tx.send(self.hub.clone())),
        }
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        for f in self.families.iter().flatten() {
            // Connections first: one that came before the hello that says who it is, and so
            // before there was a key for it, has to be known as such.
            for (s, token) in [&f.udp, &f.tcp].into_iter().zip(f.tokens).rev() {
                out.push(Watch {
                    fd: s.fd(),
                    token,
                    write: false,
                });
            }
        }
        for (c, s) in &self.streams {
            out.push(Watch {
                fd: s.sock.fd(),
                token: conn_token(*c),
                write: s.connecting || !s.backlog.is_empty(),
            });
        }
    }

    fn ready(&mut self, token: u64, now: Instant) {
        match self.tokens.get(&token).copied() {
            None => return,
            Some(Token::Hello(v6)) => {
                let mut buf = [0; 4200];
                for _ in 0..BURST {
                    let Some(f) = &self.families[v6 as usize] else {
                        break;
                    };
                    let Ok(Some(m)) = f.udp.recv(&mut buf) else {
                        break;
                    };
                    let multicast = m.dst == Some(GROUPS[v6 as usize]);
                    self.ldp.recv_hello(
                        m.src.ip(),
                        multicast,
                        m.ifindex,
                        m.ttl,
                        &buf[..m.len],
                        now,
                    );
                }
            }
            Some(Token::Listen(v6)) => {
                while let Some(Ok(Some((s, remote)))) =
                    self.families[v6 as usize].as_ref().map(|f| f.tcp.accept())
                {
                    let Ok(local) = s.local_addr() else { continue };
                    let _ = s.no_delay();
                    if self.conf.af[v6 as usize].transport != Some(local.ip()) || self.unchecked.contains(&remote.ip()) {
                        continue;
                    }
                    // The password can be newer than the connection.
                    let _ = s.tcp_md5(remote.ip(), self.keys.get(&remote.ip()).map_or("", |k| k));
                    let c = self.ldp.accepted(local, remote, now);
                    self.add(c, s, false);
                    self.act(now);
                }
            }
            Some(Token::Conn(c)) => self.stream_ready(c, now),
        }
        self.act(now);
    }

    fn deadline(&self) -> Option<Instant> {
        // Everything that arrives together is dealt with at once.
        [self.dirty, self.ldp.deadline(), self.timers.next()]
            .into_iter()
            .flatten()
            .min()
    }

    fn tick(&mut self, now: Instant) {
        self.settle(now);
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::Linger(c) => self.remove(c),
                Timer::Reopen => self.sockets(now),
                Timer::Wants => {
                    self.hub.lock().asking.remove(&BEFORE);
                    self.ldp.set_remote(self.hub.wanted(), now);
                }
            }
        }
        self.ldp.tick(now);
        self.act(now);
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        match self.filters.configure(l) {
            Err(CmdError::Unknown) => {}
            r => return r,
        }
        let (no, w) = l.words();
        if let (true, ["debug", "mpls", "ldp", w @ ..]) = (l.path.is_empty(), &w[..]) {
            let known = matches!(
                w,
                ["errors" | "event" | "labels" | "sync" | "zebra"]
                    | ["discovery", "hello", "recv" | "sent"]
                    | ["messages", "recv" | "sent"]
                    | ["messages", "recv" | "sent", "all"]
            );
            if !known {
                return Err(CmdError::Unknown);
            }
            let w = w.join(" ");
            if no {
                self.ldp.debug.remove(&w)
            } else {
                self.ldp.debug.insert(w)
            };
            return Ok(());
        }
        self.conf.configure(l)
    }

    fn apply(&mut self, now: Instant) {
        if self.waits {
            // To have heard of all routes in time.
            return self.subscribe(now);
        }
        self.ldp
            .set_config(self.conf.clone(), self.filters.clone(), now);
        // From before LDP was configured.
        self.ldp.set_remote(self.hub.wanted(), now);
        self.sockets(now);
        self.subscribe(now);
        self.act(now);
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        for d in &self.ldp.debug {
            proto_rt::putln!(o, "debug mpls ldp {d}");
        }
        o + &self.conf.config()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let w: Vec<&str> = line.split(' ').collect();
        match w[..] {
            ["show", "debugging"] | ["show", "debugging", "mpls", "ldp"] => {
                let mut o = String::from("LDP debugging status:\n");
                self.ldp
                    .debug
                    .iter()
                    .for_each(|d| proto_rt::putln!(o, "  LDP {d} debugging is on"));
                Ok(o)
            }
            ["clear", "mpls", "ldp", "neighbor", ref a @ ..] if a.len() < 2 => {
                let a = a
                    .first()
                    .map(|a| proto_rt::cli::parse(a, "address"))
                    .transpose()?;
                self.ldp.clear(a, now);
                self.act(now);
                Ok(String::new())
            }
            _ => self.ldp.show(line, now),
        }
    }

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }

    fn export(&mut self, to: &mut handover::Out, now: Instant) -> Result<(), String> {
        if self.own.is_some() {
            return Err("it has only just taken over itself".into());
        }
        // Then nothing is under way in the engine.
        self.settle(now);
        self.ldp.keepalives_until(now + Self::HANDOVER_LIMIT, now);
        self.act(now);
        self.write_down(to).map_err(|e| e.to_string())
    }
    /// Hellos go on. On connections nothing can be sent: if only a part of it left, the
    /// successor would not know.
    fn overlap(&mut self, now: Instant) {
        self.ldp.send_hellos(now);
        self.act(now);
    }
    fn overlap_deadline(&self) -> Option<Instant> {
        self.ldp.hello_deadline()
    }

    fn adopt(&mut self, from: &mut handover::In, now: Instant) -> Result<(), String> {
        self.take_over(from, now).map_err(|e| e.to_string())
    }
    fn go(&mut self, now: Instant) {
        self.waits = false;
        if self.own.is_some() {
            self.hub.adopt(&self.ldp);
            self.timers.set(Timer::Wants, now + WANTS);
            // The last that the old one has heard may still be on its way to this one.
            let _ = self.rib.sync(u64::MAX);
        }
        self.apply(now);
    }

    fn stop(&mut self, why: Stop, now: Instant) {
        self.ldp.stop(now);
        if why == Stop::Restart {
            // The RIB keeps the labels until the next process has new ones.
            self.ldp.out.retain(|o| !matches!(o, Out::Label(..) | Out::Fec(..)));
        }
        self.act(now);
        // Let the notifications arrive.
        let end = Instant::now() + Duration::from_millis(500);
        while !self.streams.is_empty() && Instant::now() < end {
            let c: Vec<Conn> = self.streams.keys().copied().collect();
            c.into_iter().for_each(|c| self.stream_ready(c, now));
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
mod tests;
