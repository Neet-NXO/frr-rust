//! Owns the sockets and connects the engines to the rest of the router.

use crate::config::Config;
use crate::engine::{port, Engine, Out};
use bfd_api::{Bfd, BfdClient, BfdEvent, SessionKey, SessionParams, SessionState};
use filter::Filters;
use module_api::handover::{bytes, maybe_time, time, In, Out as Handover};
use module_api::{
    debug, warn, CmdError, Command, ConfigLine, Context, Section, Stop, Subscription,
};
use proto_rt::{Handle, Ifaces, News, Protocol, Rng, SendOpt, Sock, Timers, Watch};
use rib_api::{Proto, RibClient, RibEvent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsFd;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Packets read before others get a turn.
const BURST: usize = 256;
const RETRY: Duration = Duration::from_secs(10);
/// An interface gets so many packets in this time, 40000 routes in a second. All at once,
/// a large table would not fit into the receivers' socket buffers, and what is lost comes
/// again only with the next periodic update, where it is lost again.
const PACE: (usize, Duration) = (16, Duration::from_millis(10));
/// How long to go on like this at the end.
const FAREWELL: Duration = Duration::from_secs(1);
/// After a crash all neighbors have answered by then. What the RIB has from before and nobody
/// has told us again goes.
const SWEEP: Duration = Duration::from_secs(60);
/// How long BFD may take to answer to a successor.
const ANSWER: Duration = Duration::from_secs(2);

const fn group(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 9))
    } else {
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 9))
    }
}

/// An instance whose VRF exists. Like [`Engine`], it is a format for new processes, as are
/// [`Line`] and [`Common`]. The sockets go with it.
#[derive(Serialize, Deserialize)]
struct Running {
    name: String,
    engine: Engine,
    #[serde(skip)]
    sock: Option<Sock>,
    /// For what older kernels do not deliver to one that is bound to a VRF. This also gets
    /// what is for others, which the engine ignores.
    #[serde(skip)]
    unbound: Option<Sock>,
    #[serde(skip)]
    token: u64,
    joined: BTreeSet<u32>,
    /// By interface.
    lines: BTreeMap<u32, Line>,
}

/// What all instances have in common.
#[derive(Serialize, Deserialize)]
struct Common {
    ifaces: Ifaces,
    #[serde(default, with = "maybe_time")]
    sweep: Option<Instant>,
    #[serde(default)]
    bfd_up: BTreeSet<SessionKey>,
}

#[derive(Serialize, Deserialize)]
struct Packet {
    src: Option<IpAddr>,
    to: SocketAddr,
    #[serde(with = "bytes")]
    data: Vec<u8>,
}

/// What waits to be sent on an interface.
#[derive(Serialize, Deserialize)]
struct Line {
    queue: VecDeque<Packet>,
    #[serde(with = "time")]
    since: Instant,
    /// Since then.
    sent: usize,
}

impl Line {
    fn next(&mut self, now: Instant) -> Option<Packet> {
        if now >= self.since + PACE.1 {
            (self.since, self.sent) = (now, 0);
        }
        if self.sent >= PACE.0 {
            return None;
        }
        let p = self.queue.pop_front()?;
        self.sent += 1;
        Some(p)
    }
    fn deadline(&self) -> Option<Instant> {
        (!self.queue.is_empty()).then(|| self.since + PACE.1)
    }
}

pub enum Input {
    Service(Option<Arc<dyn Bfd>>),
    Bfd(BfdEvent),
}

/// RIP, or with `V6` RIPng.
pub struct Manager<const V6: bool> {
    conf: Config,
    filters: Arc<Filters>,
    /// Still being changed.
    new_filters: Filters,
    debug: Arc<BTreeSet<String>>,
    ifaces: Ifaces,
    running: BTreeMap<String, Running>,
    rib: Arc<dyn RibClient>,
    subscribed: BTreeSet<Proto>,
    dirty: Option<Instant>,
    retry: Timers<()>,
    next_token: u64,
    me: Handle<Input>,
    bfd: Option<Box<dyn BfdClient>>,
    /// For a successor: the sessions of which BFD has said something.
    bfd_answers: Option<Receiver<SessionKey>>,
    /// The sessions that were up last.
    bfd_up: BTreeSet<SessionKey>,
    _bfd_watch: Option<Subscription>,
    sweep: Option<Instant>,
    /// Not before `go`.
    works: bool,
    news: Option<News>,
}

const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
    Command::config(s, syntax, help)
}
const fn x(syntax: &'static str, help: &'static str) -> Command {
    Command::exec(syntax, help)
}

const RIP: &[Command] = {
    use Section::{Interface, Rip, Top};
    &[
        c(Top, "router rip [vrf NAME]", "Routing Information Protocol"),
        c(Top, "debug rip <events|packet [<recv|send>]|zebra>", "Log RIP activity"),
        c(Rip, "allow-ecmp [(1-256)]", "Use several equally good routes"),
        c(Rip, "default-information originate", "Advertise a default route"),
        c(Rip, "default-metric (1-16)", "Metric of redistributed routes"),
        c(Rip, "log-neighbor-changes", "Log when neighbors appear and disappear"),
        c(Rip, "distance (1-255) [A.B.C.D/M [NAME]]", "Administrative distance"),
        c(Rip, "neighbor A.B.C.D", "Send updates to this address"),
        c(Rip, "network <A.B.C.D/M|IFNAME>", "Run RIP on interfaces"),
        c(Rip, "offset-list NAME <in|out> (0-16) [IFNAME]", "Add to the metric"),
        c(Rip, "passive-interface <default|IFNAME>", "Only listen"),
        c(Rip, "distribute-list [prefix] NAME <in|out> [IFNAME]", "Filter routes"),
        c(Rip, "redistribute <kernel|connected|static|bgp|ospf|isis|eigrp|nhrp|babel|openfabric> [metric (0-16)] [route-map NAME]", "Advertise other routes"),
        c(Rip, "route-map NAME <in|out> IFNAME", "Filter and change routes"),
        c(Rip, "route A.B.C.D/M", "Advertise a route"),
        c(Rip, "timers basic (1-32767) (1-32767) (1-32767)", "Update, timeout and garbage collection"),
        c(Rip, "version (1-2)", "Version to use"),
        c(Rip, "bfd default-profile NAME", "BFD profile for all neighbors"),
        c(Interface, "ip rip split-horizon [poisoned-reverse]", "Do not send routes back"),
        c(Interface, "ip rip v2-broadcast", "Broadcast instead of multicast"),
        c(Interface, "ip rip <receive|send> version <1 [2]|2|none>", "Versions to use"),
        c(Interface, "ip rip authentication mode <text|md5 [auth-length <rfc|old-ripd>]>", "Kind of authentication"),
        c(Interface, "ip rip authentication string LINE...", "Password"),
        c(Interface, "ip rip authentication key-chain NAME", "Passwords from a key chain"),
        c(Interface, "ip rip bfd [profile NAME]", "Watch the neighbors with BFD"),
        x("show ip rip [vrf NAME]", "RIP routes"),
        x("show ip rip [vrf NAME] status", "State of RIP"),
        x("show debugging rip", "What is being logged"),
        x("clear ip rip [vrf NAME]", "Forget all routes and ask for them again"),
    ]
};

const RIPNG: &[Command] = {
    use Section::{Interface, Ripng, Top};
    &[
        c(Top, "router ripng [vrf NAME]", "RIP for IPv6"),
        c(Top, "debug ripng <events|packet [<recv|send>]|zebra>", "Log RIPng activity"),
        c(Ripng, "allow-ecmp [(1-256)]", "Use several equally good routes"),
        c(Ripng, "default-information originate", "Advertise a default route"),
        c(Ripng, "default-metric (1-16)", "Metric of redistributed routes"),
        c(Ripng, "network <X:X::X:X/M|IFNAME>", "Run RIPng on interfaces"),
        c(Ripng, "offset-list NAME <in|out> (0-16) [IFNAME]", "Add to the metric"),
        c(Ripng, "passive-interface IFNAME", "Only listen"),
        c(Ripng, "ipv6 distribute-list [prefix] NAME <in|out> [IFNAME]", "Filter routes"),
        c(Ripng, "redistribute <kernel|connected|static|bgp|ospf6|isis|nhrp|babel|openfabric> [metric (0-16)] [route-map NAME]", "Advertise other routes"),
        c(Ripng, "route-map NAME <in|out> IFNAME", "Filter and change routes"),
        c(Ripng, "route X:X::X:X/M", "Advertise a route"),
        c(Ripng, "aggregate-address X:X::X:X/M", "Advertise a summary"),
        c(Ripng, "timers basic (1-65535) (1-65535) (1-65535)", "Update, timeout and garbage collection"),
        c(Interface, "ipv6 ripng split-horizon [poisoned-reverse]", "Do not send routes back"),
        x("show ipv6 ripng [vrf NAME]", "RIPng routes"),
        x("show ipv6 ripng [vrf NAME] status", "State of RIPng"),
        x("show debugging ripng", "What is being logged"),
        x("clear ipv6 ripng [vrf NAME]", "Forget all routes and ask for them again"),
    ]
};

/// Operational commands of ours: VRF, if given, and what is wanted.
enum Exec<'a> {
    Routes(&'a str),
    Status(&'a str),
    Clear(Option<&'a str>),
    Debugging,
}

fn parse<const V6: bool>(line: &str) -> Result<Exec<'_>, CmdError> {
    let w: Vec<&str> = line.split(' ').collect();
    let (ip, rip) = if V6 { ("ipv6", "ripng") } else { ("ip", "rip") };
    let (verb, rest) = match w[..] {
        ["show", "debugging"] => return Ok(Exec::Debugging),
        ["show", "debugging", r] if r == rip => return Ok(Exec::Debugging),
        [v, i, r, ref rest @ ..] if i == ip && r == rip => (v, rest.to_vec()),
        _ => return Err(CmdError::Unknown),
    };
    let (vrf, rest) = match rest[..] {
        ["vrf", v, ref r @ ..] => (Some(v), r.to_vec()),
        ref r => (None, r.to_vec()),
    };
    match (verb, &rest[..]) {
        ("show", []) => Ok(Exec::Routes(vrf.unwrap_or("default"))),
        ("show", ["status"]) => Ok(Exec::Status(vrf.unwrap_or("default"))),
        ("clear", []) => Ok(Exec::Clear(vrf)),
        _ => Err(CmdError::Unknown),
    }
}

impl<const V6: bool> Manager<V6> {
    const TITLE: &'static str = if V6 { "RIPng" } else { "RIP" };

    fn open(vrf: &str) -> io::Result<Sock> {
        // Updates must not leave the link. Replies to requests from further away
        // are possible, but a hop limit of 1 is what keeps RIP inside.
        let s = Sock::udp(V6)?
            .reuse()?
            .ttl(if V6 { 255 } else { 1 })?
            .multicast_loop(false)?;
        let mut s = s.control_traffic()?.buffers(1 << 20)?;
        if !V6 {
            s.unicast_ttl(64)?;
            s = s.broadcast()?;
        }
        if vrf != "default" {
            s = s.device(vrf)?;
        }
        s.port(port(V6))
    }

    /// Bring instances, sockets and engines in line with everything else.
    fn refresh(&mut self, now: Instant) {
        if !self.works {
            return self.subscribe(false);
        }
        let vrfs: BTreeMap<String, _> = self
            .conf
            .instances
            .keys()
            .filter_map(|n| Some((n.clone(), self.ifaces.vrf(n)?)))
            .collect();
        let gone: Vec<String> = self
            .running
            .iter()
            .filter(|(n, r)| vrfs.get(*n) != Some(&r.engine.vrf))
            .map(|(n, _)| n.clone())
            .collect();
        for n in gone {
            self.act(&n, now);
            if let Some(mut r) = self.running.remove(&n) {
                r.engine.stop(now);
                let out = std::mem::take(&mut r.engine.out);
                self.carry_out(&mut r, out, now);
                self.drain(&mut r);
                let _ = self.rib.flush(Some(r.engine.vrf));
            }
        }
        let mut fresh = vec![];
        for (n, id) in vrfs {
            let r = self.running.entry(n.clone()).or_insert_with(|| {
                self.next_token += 1;
                fresh.push(n.clone());
                Running {
                    name: n.clone(),
                    engine: Engine::new(V6, id, Rng::from_system(), now),
                    sock: None,
                    unbound: None,
                    token: self.next_token,
                    joined: BTreeSet::new(),
                    lines: BTreeMap::new(),
                }
            });
            if r.sock.is_none() {
                match Self::open(&n) {
                    Ok(s) => {
                        r.sock = Some(s);
                        if V6 && n != "default" && module_api::kernel::vrfs_are_new() {
                            r.unbound = Self::open("default").map_err(|e| warn!("{}: {e}", Self::NAME)).ok();
                        }
                        r.joined.clear();
                    }
                    Err(e) => {
                        warn!("{}: port {}: {e}; trying again", Self::NAME, port(V6));
                        self.retry.set((), now + RETRY);
                        continue;
                    }
                }
            }
            r.engine.debug = self.debug.clone();
            r.engine
                .set_config(&self.conf.instances[&n], &self.filters, now);
            r.engine.set_links(&self.ifaces, &self.conf.ifs, now);
            self.act(&n, now);
        }
        self.subscribe(!fresh.is_empty());
    }

    /// Have the routes that are to be redistributed sent, all of them again if some are new.
    fn subscribe(&mut self, again: bool) {
        let want: BTreeSet<Proto> = self
            .conf
            .instances
            .values()
            .flat_map(|i| i.redistribute.keys().copied())
            .collect();
        if want != self.subscribed || (again && !want.is_empty()) {
            let s = |redistribute| rib_api::Subscription {
                interfaces: true,
                vrfs: true,
                redistribute,
                ..Default::default()
            };
            if again && !self.subscribed.is_empty() {
                let _ = self.rib.subscribe(s(vec![]));
            }
            let _ = self.rib.subscribe(s(want.iter().copied().collect()));
            self.subscribed = want;
        }
    }

    fn act(&mut self, vrf: &str, now: Instant) {
        let Some(mut r) = self.running.remove(vrf) else {
            return;
        };
        r.engine.flush();
        let out = std::mem::take(&mut r.engine.out);
        self.carry_out(&mut r, out, now);
        self.running.insert(vrf.into(), r);
    }

    fn carry_out(&mut self, r: &mut Running, out: Vec<Out>, now: Instant) {
        let vrf = r.engine.vrf;
        let session = |peer, ifindex| SessionKey::single_hop(peer, ifindex, vrf);
        for o in out {
            match o {
                Out::Routes(b) => drop(self.rib.submit(b)),
                Out::Join { ifindex, on } => {
                    let Some(s) = &r.sock else { continue };
                    if on {
                        if let Err(e) = s.join_in(group(V6), ifindex, vrf.0) {
                            warn!(
                                "{}: joining the group on {}: {e}",
                                Self::NAME,
                                self.ifaces.name(ifindex)
                            );
                        }
                        r.joined.insert(ifindex);
                    } else if r.joined.remove(&ifindex) {
                        let _ = s.leave(group(V6), ifindex);
                    }
                }
                Out::Send {
                    ifindex,
                    src,
                    to,
                    data,
                } => {
                    let to = to.unwrap_or(SocketAddr::new(group(V6), port(V6)));
                    let to = match to {
                        SocketAddr::V6(a) => {
                            SocketAddrV6::new(*a.ip(), a.port(), 0, ifindex).into()
                        }
                        a => a,
                    };
                    let line = r.lines.entry(ifindex).or_insert_with(|| Line {
                        queue: VecDeque::new(),
                        since: now,
                        sent: 0,
                    });
                    line.queue.push_back(Packet { src, to, data });
                }
                Out::Watch {
                    peer,
                    ifindex,
                    profile,
                } => {
                    if let Some(b) = &self.bfd {
                        let _ = b.register(
                            session(peer, ifindex),
                            SessionParams {
                                profile,
                                ..Default::default()
                            },
                        );
                    }
                }
                Out::Unwatch { peer, ifindex } => {
                    self.bfd_up.remove(&session(peer, ifindex));
                    if let Some(b) = &self.bfd {
                        let _ = b.deregister(&session(peer, ifindex));
                    }
                }
            }
        }
        self.transmit(r, now);
    }

    /// Send what may be sent now.
    fn transmit(&self, r: &mut Running, now: Instant) {
        for (&ifindex, line) in &mut r.lines {
            while let Some(p) = line.next(now) {
                let Some(s) = &r.sock else { continue };
                let opt = SendOpt {
                    src: p.src,
                    ifindex,
                    ttl: None,
                };
                if let Err(e) = s.send(&p.data, p.to, opt) {
                    debug!(
                        "{}: sending to {} on {}: {e}",
                        Self::NAME,
                        p.to,
                        self.ifaces.name(ifindex)
                    );
                }
            }
        }
    }

    /// Send all that is left before an instance ends.
    fn drain(&self, r: &mut Running) {
        let end = Instant::now() + FAREWELL;
        while let Some(t) = r.lines.values().filter_map(Line::deadline).min() {
            if t < end {
                std::thread::sleep(t.saturating_duration_since(Instant::now()));
            } else {
                r.lines.values_mut().for_each(|l| l.sent = 0);
            }
            self.transmit(r, Instant::now());
        }
    }

    /// Have BFD watch the neighbors, as far as it does not already.
    fn register(&self) {
        let Some(b) = &self.bfd else { return };
        for r in self.running.values() {
            for ((peer, ifindex), profile) in r.engine.watched() {
                let k = SessionKey::single_hop(*peer, *ifindex, r.engine.vrf);
                let _ = b.register(k, SessionParams { profile: profile.clone(), ..Default::default() });
            }
        }
    }

    /// For a successor: from now on, what the RIB has told this process counts.
    fn catch_up(&mut self, now: Instant) {
        let Some(news) = self.news.take() else { return };
        for r in self.running.values_mut() {
            for (p, proto, a) in news.changes(r.engine.vrf, r.engine.foreign().collect::<Vec<_>>()) {
                r.engine.redistributed(p, proto, a, now);
            }
        }
        self.ifaces = news.ifaces;
        self.refresh(now);
    }

    fn instance(&self, vrf: &str) -> Result<&Running, String> {
        if !self.conf.instances.contains_key(vrf) {
            return Err(format!("% {} instance not found\n", Self::TITLE));
        }
        self.running
            .get(vrf)
            .ok_or_else(|| format!("% {} instance is disabled\n", Self::TITLE))
    }
}

impl<const V6: bool> Protocol for Manager<V6> {
    type Input = Input;
    const NAME: &'static str = if V6 { "ripng" } else { "rip" };
    const COMMANDS: &'static [Command] = if V6 { RIPNG } else { RIP };
    const MIB: Option<&'static [u32]> = if V6 { None } else { Some(crate::mib::ROOT) };

    fn mib(&self, _now: Instant, o: &mut proto_rt::mib::Objects) {
        if let Some(r) = self.running.get("default") {
            r.engine.mib(o);
        }
    }

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(V6, l)
            || l.line
                .starts_with(if V6 { "debug ripng " } else { "debug rip " })
    }
    fn runs(l: &ConfigLine) -> bool {
        l.top().starts_with(&["router", if V6 { "ripng" } else { "rip" }])
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        match parse::<V6>(line)? {
            Exec::Debugging => Err(CmdError::Unknown),
            Exec::Clear(_) => Ok(String::new()),
            _ => Ok(format!("% {} instance not found\n", Self::TITLE)),
        }
    }

    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Self> {
        let proto = if V6 { Proto::Ripng } else { Proto::Rip };
        let works = !ctx.takes_over();
        let rib = ctx
            .connect_rib(proto, me.rib_sink())
            .map_err(io::Error::other)?;
        if works {
            rib.will_sweep(None).map_err(io::Error::other)?;
        }
        let s = rib_api::Subscription {
            interfaces: true,
            vrfs: true,
            ..Default::default()
        };
        rib.subscribe(s).map_err(io::Error::other)?;
        let h = me.clone();
        let watch = (!V6).then(|| {
            ctx.services().watch::<dyn Bfd>(move |s| {
                h.send(Input::Service(s));
            })
        });
        Ok(Manager {
            conf: Config::new(V6),
            filters: Default::default(),
            new_filters: Filters::default(),
            debug: Default::default(),
            ifaces: Ifaces::default(),
            running: BTreeMap::new(),
            rib,
            subscribed: BTreeSet::new(),
            dirty: None,
            retry: Timers::default(),
            next_token: 0,
            me,
            bfd: None,
            bfd_answers: None,
            bfd_up: BTreeSet::new(),
            _bfd_watch: watch,
            sweep: works.then(|| Instant::now() + SWEEP),
            works,
            news: (!works).then(News::default),
        })
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        if let Some(n) = &mut self.news {
            return match ev {
                RibEvent::Synced(_) => self.catch_up(now),
                ev => n.update(ev),
            };
        }
        match ev {
            RibEvent::Redistribute { vrf, routes } => {
                for r in self.running.values_mut().filter(|r| r.engine.vrf == vrf) {
                    routes.iter().for_each(|x| {
                        r.engine
                            .redistributed(x.prefix, x.proto, x.route.as_ref(), now)
                    });
                }
                self.running.values_mut().for_each(|r| r.engine.flush());
            }
            ev => {
                self.ifaces.update(&ev);
                self.dirty = self.dirty.or(Some(now));
            }
        }
    }

    fn input(&mut self, i: Input, now: Instant) {
        match i {
            Input::Service(None) => {
                self.bfd = None;
                self.bfd_up.clear();
            }
            Input::Service(Some(b)) => {
                let h = self.me.clone();
                let (tx, rx) = channel();
                self.bfd_answers = (!self.works).then_some(rx);
                let sink = Box::new(move |e: BfdEvent| {
                    let _ = tx.send(e.key);
                    h.send(Input::Bfd(e));
                });
                self.bfd = b.connect(Self::NAME, sink).ok();
                self.register();
            }
            Input::Bfd(e) => {
                // The first event does not say that it was up before.
                let was_up = self.bfd_up.remove(&e.key) || e.failed();
                if e.state == SessionState::Up {
                    self.bfd_up.insert(e.key);
                }
                if e.state != SessionState::Down || !was_up {
                    return;
                }
                let vrfs: Vec<String> = self
                    .running
                    .iter()
                    .filter(|r| r.1.engine.vrf == e.key.vrf)
                    .map(|r| r.0.clone())
                    .collect();
                for v in vrfs {
                    if let Some(r) = self.running.get_mut(&v) {
                        r.engine.peer_failed((e.key.peer, e.key.ifindex), now);
                    }
                    self.act(&v, now);
                }
            }
        }
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        out.extend(self.running.values().flat_map(|r| {
            let all = r.sock.iter().chain(&r.unbound);
            all.map(|s| Watch { fd: s.fd(), token: r.token, write: false })
        }));
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let Some(vrf) = self
            .running
            .iter()
            .find(|r| r.1.token == token)
            .map(|r| r.0.clone())
        else {
            return;
        };
        let r = self.running.get_mut(&vrf).unwrap();
        let mut buf = [0; 9100];
        for s in r.sock.iter().chain(&r.unbound) {
            for _ in 0..BURST {
                match s.recv(&mut buf) {
                    Ok(Some(m)) => {
                        let multicast = m.dst.is_some_and(|d| d.is_multicast());
                        r.engine
                            .receive(m.src, m.ifindex, m.ttl, multicast, &buf[..m.len], now);
                    }
                    Ok(None) => break,
                    Err(e) => {
                        debug!("{}: receiving: {e}", Self::NAME);
                        break;
                    }
                }
            }
        }
        self.act(&vrf, now);
    }

    fn deadline(&self) -> Option<Instant> {
        self.running
            .values()
            .filter_map(|r| r.engine.deadline())
            .chain(self.running.values().flat_map(|r| r.lines.values().filter_map(Line::deadline)))
            .chain(self.dirty)
            .chain(self.retry.next())
            .chain(self.sweep)
            .min()
    }

    fn tick(&mut self, now: Instant) {
        if self.dirty.take().is_some() | self.retry.pop(now).is_some() {
            self.refresh(now);
        }
        if self.sweep.is_some_and(|t| t <= now) {
            self.sweep = None;
            let _ = self.rib.sweep();
        }
        let all: Vec<String> = self.running.keys().cloned().collect();
        for v in all {
            if let Some(r) = self.running.get_mut(&v) {
                r.engine.tick(now);
            }
            self.act(&v, now);
        }
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        match self.new_filters.configure(l) {
            Err(CmdError::Unknown) => {}
            r => return r,
        }
        let (no, w) = l.words();
        match w[..] {
            ["debug", p, ref w @ ..] if l.path.is_empty() && p == Self::NAME => {
                let which: &[&str] = match w {
                    ["events"] => &["events"],
                    ["zebra"] => &["zebra"],
                    ["packet"] => &["packet recv", "packet send"],
                    ["packet", "recv"] => &["packet recv"],
                    ["packet", "send"] => &["packet send"],
                    _ => return Err(CmdError::Unknown),
                };
                let d = Arc::make_mut(&mut self.debug);
                for x in which {
                    if no {
                        d.remove(*x);
                    } else {
                        d.insert(x.to_string());
                    }
                }
                Ok(())
            }
            _ => self.conf.configure(l),
        }
    }

    fn apply(&mut self, now: Instant) {
        if self.new_filters != *self.filters {
            self.filters = Arc::new(self.new_filters.clone());
        }
        self.refresh(now);
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        let both = self.debug.contains("packet recv") && self.debug.contains("packet send");
        if both {
            proto_rt::putln!(o, "debug {} packet", Self::NAME);
        }
        for d in self
            .debug
            .iter()
            .filter(|d| !(both && d.starts_with("packet")))
        {
            proto_rt::putln!(o, "debug {} {d}", Self::NAME);
        }
        o + &self.conf.config()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let e = parse::<V6>(line)?;
        Ok(match e {
            Exec::Routes(v) => self
                .instance(v)
                .map_or_else(|e| e, |r| r.engine.show_routes(now)),
            Exec::Status(v) => self
                .instance(v)
                .map_or_else(|e| e, |r| r.engine.show_status(now)),
            Exec::Clear(v) => {
                if let Some(v) = v {
                    if let Err(e) = self.instance(v) {
                        return Ok(e);
                    }
                }
                let all: Vec<String> = self
                    .running
                    .keys()
                    .filter(|n| v.is_none_or(|v| v == *n))
                    .cloned()
                    .collect();
                for v in all {
                    if let Some(r) = self.running.get_mut(&v) {
                        r.engine.clear(now);
                    }
                    self.act(&v, now);
                }
                // Redistributed ones, too.
                self.subscribe(true);
                String::new()
            }
            Exec::Debugging => {
                let mut o = format!("{} debugging status:\n", Self::TITLE);
                for d in self.debug.iter() {
                    let d = match d.as_str() {
                        "events" => "event",
                        "packet recv" => "packet receive",
                        d => d,
                    };
                    proto_rt::putln!(o, "  {} {d} debugging is on", Self::TITLE);
                }
                o
            }
        })
    }

    const HANDOVER: u32 = 1;
    /// Neighbors wait much longer for the next update.
    const HANDOVER_LIMIT: Duration = Duration::from_secs(10);
    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }
    fn export(&mut self, to: &mut Handover, now: Instant) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        if self.dirty.take().is_some() {
            self.refresh(now);
        }
        let all: Vec<String> = self.running.keys().cloned().collect();
        all.iter().for_each(|v| self.act(v, now));
        to.put("common", &Common { ifaces: self.ifaces.clone(), sweep: self.sweep, bfd_up: self.bfd_up.clone() }).map_err(e)?;
        for r in self.running.values() {
            let fds: Vec<_> = r.sock.iter().chain(&r.unbound).map(|s| s.as_fd()).collect();
            to.put_with("instance", r, &fds).map_err(e)?;
        }
        Ok(())
    }
    fn adopt(&mut self, from: &mut In, now: Instant) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        while let Some(mut r) = from.next().map_err(e)? {
            match r.kind() {
                "common" => {
                    let c: Common = r.get().map_err(e)?;
                    (self.ifaces, self.sweep, self.bfd_up) = (c.ifaces, c.sweep, c.bfd_up);
                }
                "instance" => {
                    let mut i: Running = r.get().map_err(e)?;
                    let conf = self.conf.instances.get(&i.name).ok_or("an instance that is not configured")?;
                    i.engine.debug = self.debug.clone();
                    i.engine.adopt(conf, &self.filters, &self.ifaces, &self.conf.ifs, &i.joined);
                    let mut fds = r.fds.drain(..);
                    i.sock = fds.next().map(|f| Sock::from_fd(f, V6, i.engine.vrf.0));
                    i.unbound = fds.next().map(|f| Sock::from_fd(f, V6, 0));
                    if i.sock.is_none() {
                        self.retry.set((), now + RETRY);
                    }
                    self.next_token += 1;
                    i.token = self.next_token;
                    self.running.insert(i.name.clone(), i);
                }
                _ => r.unknown().map_err(e)?,
            }
        }
        // Before the old one lets go of the sessions, BFD has to know that they are still wanted.
        self.register();
        let mut open = self.bfd_up.clone();
        let answers = self.bfd_answers.take();
        while !open.is_empty() {
            let k = answers.as_ref().and_then(|a| a.recv_timeout(ANSWER).ok());
            open.remove(&k.ok_or("BFD does not answer")?);
        }
        Ok(())
    }
    fn go(&mut self, now: Instant) {
        self.works = true;
        if self.running.is_empty() || self.rib.sync(0).is_err() {
            self.catch_up(now);
        }
    }

    fn stop(&mut self, why: Stop, now: Instant) {
        if why == Stop::Restart {
            return;
        }
        let all: Vec<String> = self.running.keys().cloned().collect();
        for v in all {
            if let Some(r) = self.running.get_mut(&v) {
                r.engine.stop(now);
            }
            self.act(&v, now);
            if let Some(mut r) = self.running.remove(&v) {
                self.drain(&mut r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        testnet::formats(&[include_str!("handover-1.hex")], |b| {
            let v: (Common, Vec<Running>) = rmp_serde::from_slice(b).unwrap();
            rmp_serde::to_vec_named(&v).unwrap()
        });
    }
}
