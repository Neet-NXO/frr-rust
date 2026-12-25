//! Owns the sockets and connects the engine to the rest of the router.

use crate::config::Config;
use crate::engine::{Engine, Gre, Out, To};
use crate::handover::{self, Local};
use crate::net::{prepare, Netlink, Nflog, Tunnels};
use crate::vici;
use module_api::handover::{In, Out as ToNext};
use module_api::{debug, info, warn, CmdError, Command, ConfigLine, Context, Section, Stop};
use proto_rt::cli::{show, strip};
use proto_rt::{putln, Handle, Ifaces, Protocol, Watch};
use rib_api::{NextHop, NextHopGroup, Prefix, Proto, RibClient, RibEvent, RouteAttrs, RouteBatch, VrfId};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BURST: usize = 256;
const DISTANCE: u8 = 10;
/// Not one of those that the event loop uses.
const SYNC: u64 = 1 << 32;
const DEBUGS: [&str; 6] = ["common", "event", "interface", "kernel", "route", "vici"];
/// Where strongSwan listens; the environment variable FRR_VICI_SOCKET overrides it.
const VICI: [&str; 2] = ["/var/run/charon.vici", "/var/run/strongswan/charon.vici"];
/// Another place, for tests.
pub static VICI_SOCKET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
const VICI_RETRY: Duration = Duration::from_secs(2);
const EVENT_RETRY: Duration = Duration::from_secs(10);
/// What may wait for a program that does not read.
const BACKLOG: usize = 1 << 20;

/// A connection to a local program, made again if it breaks.
#[derive(Default)]
struct Link {
    sock: Option<UnixStream>,
    out: Vec<u8>,
    retry: Option<Instant>,
}

impl Link {
    fn send(&mut self, b: &[u8]) {
        if self.out.len() + b.len() > BACKLOG {
            // Rather start again than let it read half of what there was.
            return self.sock = None;
        }
        self.out.extend_from_slice(b);
        self.flush();
    }
    fn flush(&mut self) {
        while let Some(s) = self.sock.as_mut().filter(|_| !self.out.is_empty()) {
            match s.write(&self.out) {
                Ok(n) if n > 0 => drop(self.out.drain(..n)),
                Err(e) if proto_rt::sock::would_block(&e) => break,
                _ => self.sock = None,
            }
        }
    }
    /// What has come; the connection may be gone after it.
    fn read(&mut self) -> Vec<u8> {
        self.flush();
        let mut all = vec![];
        let mut buf = [0; 16384];
        while let Some(s) = &mut self.sock {
            match s.read(&mut buf) {
                Ok(n) if n > 0 => all.extend_from_slice(&buf[..n]),
                Err(e) if proto_rt::sock::would_block(&e) => break,
                _ => self.sock = None,
            }
        }
        all
    }
    fn watch(&self, token: u64) -> Option<Watch> {
        self.sock.as_ref().map(|s| Watch { fd: s.as_raw_fd(), token, write: !self.out.is_empty() })
    }
}

fn connect(path: &str) -> io::Result<UnixStream> {
    let s = UnixStream::connect(path)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

pub enum Input {
    Resolved { ifindex: u32, id: u32, addrs: Option<Vec<IpAddr>> },
}

pub struct Manager {
    conf: Config,
    engine: Engine,
    ifaces: Ifaces,
    gre: BTreeMap<u32, Gre>,
    rib: Arc<dyn RibClient>,
    me: Handle<Input>,
    tunnels: Tunnels,
    netlink: Netlink,
    neighbors: Netlink,
    /// For redirects and for multicast.
    nflog: [Option<(u16, Nflog)>; 2],
    vici: Link,
    vici_reader: vici::Reader,
    events: Link,
    event_text: Vec<u8>,
    debug: BTreeSet<String>,
    dirty: Option<Instant>,
    /// Another process works still, whose place this one will take, or may have known more of
    /// the interfaces than this one does so far.
    waits: bool,
}

const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
    Command::config(s, syntax, help)
}

const COMMANDS: &[Command] = {
    use Section::{Interface, Top};
    &[
        c(Top, "nhrp event socket SOCKET", "Ask a program behind this socket about new bindings"),
        c(Top, "nhrp nflog-group (1-65535)", "Netfilter log group of packets to send redirects for"),
        c(Top, "nhrp multicast-nflog-group (1-65535)", "Netfilter log group of multicast packets to pass on"),
        c(Top, "debug nhrp <all|common|event|interface|kernel|route|vici>", "Log NHRP activity"),
        c(Interface, "tunnel protection vici profile PROFILE [fallback-profile FALLBACK]", "Use IPsec, with a profile of strongSwan"),
        c(Interface, "tunnel source INTERFACE", "Interface that the tunnel is bound to"),
        c(Interface, "<ip|ipv6> nhrp network-id (1-4294967295)", "Enable NHRP; interfaces with the same number are one network"),
        c(Interface, "<ip|ipv6> nhrp <shortcut|redirect>", "Make, or tell others about, shorter ways"),
        c(Interface, "<ip|ipv6> nhrp registration no-unique", "Allow others to register our address"),
        c(Interface, "<ip|ipv6> nhrp holdtime (1-65000)", "Seconds for which our answers are valid"),
        c(Interface, "<ip|ipv6> nhrp authentication PASSWORD", "Password in all packets, up to 8 characters"),
        c(Interface, "ip nhrp mtu <(576-1500)|opennhrp>", "MTU to announce"),
        c(Interface, "<ip|ipv6> nhrp map <A.B.C.D|X:X::X:X> <A.B.C.D|local>", "Where an address is"),
        c(Interface, "<ip|ipv6> nhrp map multicast <A.B.C.D|X:X::X:X|dynamic>", "Where to send multicast packets"),
        c(Interface, "<ip|ipv6> nhrp nhs <A.B.C.D|X:X::X:X|dynamic> nbma <A.B.C.D|FQDN>", "Server to register at"),
        Command::exec("show <ip|ipv6> nhrp [cache|nhs|shortcut|opennhrp] [json]", "Known addresses, servers and shortcuts"),
        Command::exec("show dmvpn [json]", "Connections and their IPsec state"),
        Command::exec("clear <ip|ipv6> nhrp <cache|shortcut>", "Forget what was learned"),
        Command::exec("show debugging nhrp", "What is being logged"),
    ]
};

impl Manager {
    fn act(&mut self) {
        let mut batch = RouteBatch::new(VrfId::DEFAULT);
        while !self.engine.out.is_empty() {
            for o in std::mem::take(&mut self.engine.out) {
                self.perform(o, &mut batch);
            }
        }
        if !batch.is_empty() {
            let _ = self.rib.submit(batch);
        }
    }

    fn perform(&mut self, o: Out, batch: &mut RouteBatch) {
        match o {
            Out::Send { ifindex, to, ethertype, data } => {
                if let Err(e) = self.tunnels.send(ifindex, to, ethertype, &data) {
                    debug!("{}: sending to {to}: {e}", self.ifaces.name(ifindex));
                }
            }
            Out::Neighbor { ifindex, addr, nbma } => {
                if self.debug.contains("kernel") {
                    debug!("{}: neighbor {addr} at {nbma:?}", self.ifaces.name(ifindex));
                }
                // Without its interface it is gone anyway.
                if self.ifaces.get(ifindex).is_some_and(|i| i.admin_up) {
                    if let Err(e) = self.netlink.set_neighbor(ifindex, addr, nbma) {
                        warn!("{}: neighbor {addr}: {e}", self.ifaces.name(ifindex));
                    }
                }
            }
            Out::Usage(k) => {
                if let Ok(Some(t)) = self.netlink.idle(k.0, k.1) {
                    self.engine.idle(&k, t, Instant::now());
                }
            }
            Out::Route { prefix, to } => route(batch, prefix, to),
            Out::Resolve { ifindex, id, name } => self.resolve(ifindex, id, name),
            Out::Prepare { ifindex, name, v6 } => {
                if let Err(e) = prepare(&name, v6) {
                    warn!("{e}");
                }
                if let Err(e) = self.netlink.arp_on(ifindex) {
                    warn!("{name}: enabling ARP: {e}");
                }
            }
            Out::Link { ifindex, link } => {
                let (name, below) = (self.ifaces.name(ifindex), self.ifaces.name(link));
                match self.netlink.set_link(ifindex, link) {
                    Ok(()) => info!("{name}: bound to {below}"),
                    Err(e) => warn!("{name}: binding to {below}: {e}"),
                }
                self.look_at(ifindex);
                self.dirty = self.dirty.or(Some(Instant::now()));
            }
            Out::Initiate { profile, local, remote, prio } => {
                if self.debug.contains("vici") {
                    debug!("VICI: initiate {profile} {local} - {remote}");
                }
                self.tell_vici(&vici::initiate(&profile, local, remote, prio));
            }
            Out::Terminate { profile } => self.tell_vici(&vici::request("terminate", &[("ike", &profile)])),
            Out::TerminateIke(id) => self.tell_vici(&vici::request("terminate", &[("ike-id", &id.to_string())])),
            Out::Event(t) => {
                if self.debug.contains("event") {
                    debug!("event: {}", t.trim_end().replace('\n', " "));
                }
                self.events.send(t.as_bytes());
            }
        }
    }

    /// Without a connection there is nobody to do it; it is asked for again later.
    fn tell_vici(&mut self, b: &[u8]) {
        if self.vici.sock.is_some() {
            self.vici.send(b);
        }
    }

    fn resolve(&self, ifindex: u32, id: u32, name: String) {
        let me = self.me.clone();
        let done = move |addrs| {
            me.send(Input::Resolved { ifindex, id, addrs });
        };
        if let Ok(a) = name.parse::<IpAddr>() {
            return done(Some(vec![a]));
        }
        // This can take long.
        let r = std::thread::Builder::new().name("nhrp-dns".into()).spawn(move || {
            let r = (name.as_str(), 0).to_socket_addrs();
            done(r.ok().map(|a| a.map(|a| a.ip()).filter(|a| a.is_ipv4()).collect::<BTreeSet<_>>().into_iter().collect()));
        });
        if let Err(e) = r {
            warn!("resolver: {e}");
        }
    }

    fn look_at(&mut self, ifindex: u32) {
        match self.netlink.gre(ifindex) {
            Ok(Some(g)) => drop(self.gre.insert(ifindex, g)),
            _ => drop(self.gre.remove(&ifindex)),
        }
    }

    fn refresh(&mut self, now: Instant) {
        self.engine.refresh(&self.conf, &self.ifaces, &self.gre, now);
        self.act();
    }

    fn sockets(&mut self) {
        for (i, want) in [self.conf.nflog, self.conf.multicast_nflog].into_iter().enumerate() {
            if self.nflog[i].as_ref().map(|n| n.0) != want {
                // First give up the old one: a group has one listener.
                self.nflog[i] = None;
                self.nflog[i] = want.and_then(|g| match Nflog::new(g) {
                    Ok(n) => Some((g, n)),
                    Err(e) => {
                        warn!("netfilter log group {g}: {e}");
                        None
                    }
                });
            }
        }
    }

    fn connect(&mut self, now: Instant) {
        let due = |l: &Link| l.sock.is_none() && l.retry.is_none_or(|t| t <= now);
        let protected = self.conf.ifs.values().any(|i| i.1.protection.is_some());
        if !protected {
            self.vici = Link::default();
        } else if due(&self.vici) {
            self.vici.retry = Some(now + VICI_RETRY);
            self.vici_reader = vici::Reader::default();
            let own = VICI_SOCKET.get().cloned().or_else(|| std::env::var("FRR_VICI_SOCKET").ok());
            let s = match &own {
                Some(p) => connect(p),
                None => connect(VICI[0]).or_else(|_| connect(VICI[1])),
            };
            match s {
                Ok(s) => {
                    info!("connected to strongSwan");
                    (self.vici.sock, self.vici.out) = (Some(s), vec![]);
                    self.vici.send(&vici::greeting());
                }
                Err(e) if self.debug.contains("vici") => debug!("VICI: {e}"),
                Err(_) => {}
            }
        }
        if let Some(p) = self.conf.event_socket.as_ref().filter(|_| due(&self.events)) {
            self.events.retry = Some(now + EVENT_RETRY);
            self.event_text.clear();
            match connect(p) {
                Ok(s) => {
                    info!("connected to the event manager");
                    self.events.sock = Some(s);
                    self.events.flush();
                }
                Err(e) => {
                    warn!("event socket {p}: {e}");
                    self.events.out.clear();
                }
            }
        }
    }

    fn read_vici(&mut self, now: Instant) {
        let b = self.vici.read();
        match self.vici_reader.feed(&b) {
            Some(all) => {
                for e in all {
                    if self.debug.contains("vici") {
                        debug!("VICI: {e:?}");
                    }
                    match e {
                        vici::Event::Up(sa) => self.engine.sa_up(sa, now),
                        vici::Event::Down(id) => self.engine.sa_down(id, now),
                        vici::Event::Problem(t) => warn!("VICI: strongSwan: {t}"),
                    }
                }
            }
            None => self.vici.sock = None,
        }
        if self.vici.sock.is_none() {
            warn!("lost the connection to strongSwan");
            self.engine.sas_lost(now);
            self.vici.retry = Some(now + VICI_RETRY);
        }
    }

    fn read_events(&mut self, now: Instant) {
        self.event_text.extend(self.events.read());
        while let Some(n) = self.event_text.windows(2).position(|w| w == b"\n\n") {
            let t: Vec<u8> = self.event_text.drain(..n + 2).collect();
            let t = String::from_utf8_lossy(&t).into_owned();
            let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('='));
            if let (Some(id), Some(r)) = (get("eventid").and_then(|v| v.parse().ok()), get("result")) {
                self.engine.authorized(id, r == "accept", now);
            }
        }
        if self.events.sock.is_none() || self.event_text.len() > BACKLOG {
            self.events = Link { retry: Some(now + Duration::from_millis(10)), ..Default::default() };
        }
    }
}

impl Manager {
    fn write(&self, to: &mut ToNext) -> io::Result<()> {
        to.put_with("tunnels", &(), &[self.tunnels.as_fd()])?;
        to.put_with("netlink", &(), &[self.netlink.as_fd()])?;
        to.put_with("neighbors", &(), &[self.neighbors.as_fd()])?;
        for (kind, n) in ["nflog", "multicast nflog"].iter().zip(&self.nflog) {
            if let Some((group, n)) = n {
                to.put_with(kind, group, &[n.0.as_fd()])?;
            }
        }
        for (kind, l, partial) in [("vici", &self.vici, &self.vici_reader.0), ("events", &self.events, &self.event_text)] {
            let fds: Vec<_> = l.sock.iter().map(|s| s.as_fd()).collect();
            to.put_with(kind, &Local { out: l.out.clone(), partial: partial.clone(), retry: l.retry }, &fds)?;
        }
        handover::write(to, &self.engine)
    }

    fn read(&mut self, from: &mut In, now: Instant) -> io::Result<()> {
        self.engine.ask = self.conf.event_socket.is_some();
        handover::read(from, &mut self.engine, &self.conf, now, |mut r| {
            match r.kind() {
                "tunnels" => self.tunnels = r.fd()?.into(),
                "netlink" => self.netlink = r.fd()?.try_into()?,
                "neighbors" => self.neighbors = r.fd()?.try_into()?,
                kind @ ("nflog" | "multicast nflog") => {
                    let i = (kind != "nflog") as usize;
                    self.nflog[i] = Some((r.get()?, Nflog(r.fd()?.try_into()?)));
                }
                kind @ ("vici" | "events") => {
                    let vici = kind == "vici";
                    let l: Local = r.get()?;
                    let link = Link { sock: r.fds.pop().map(UnixStream::from), out: l.out, retry: l.retry };
                    if vici {
                        (self.vici, self.vici_reader.0) = (link, l.partial);
                    } else {
                        (self.events, self.event_text) = (link, l.partial);
                    }
                }
                _ => r.unknown()?,
            }
            Ok(())
        })
    }
}

fn route(batch: &mut RouteBatch, prefix: Prefix, to: Option<To>) {
    let mut limit = None;
    let nh = match to {
        None => return batch.withdraw(prefix),
        Some(To::Interface { ifindex, mtu }) => {
            limit = Some(mtu as u32).filter(|m| *m != 0);
            NextHop::interface(ifindex)
        }
        Some(To::Via { gateway, ifindex }) => NextHop { ifindex, onlink: true, ..NextHop::gateway(gateway) },
        Some(To::Reject) => NextHop::blackhole(),
    };
    let a = batch.attrs(RouteAttrs { mtu: limit, ..RouteAttrs::new(NextHopGroup::new(vec![nh], false), DISTANCE) });
    batch.add(prefix, a);
}

impl Protocol for Manager {
    type Input = Input;
    const NAME: &'static str = "nhrp";
    const COMMANDS: &'static [Command] = COMMANDS;

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || l.line.starts_with("debug nhrp ")
    }
    fn runs(l: &ConfigLine) -> bool {
        matches!((l.section(), &l.words().1[..]), (Section::Interface, ["ip" | "ipv6", "nhrp", ..]))
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        answer(&mut Engine::default(), &BTreeSet::new(), line, Instant::now())
    }

    /// The sockets of a successor are for the case that there is nothing to take over. Until
    /// `go`, nobody reads what comes in.
    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Manager> {
        let rib = ctx.connect_rib(Proto::Nhrp, me.rib_sink()).map_err(io::Error::other)?;
        let s = rib_api::Subscription { interfaces: true, redistribute: Proto::ALL.to_vec(), ..Default::default() };
        rib.subscribe(s).map_err(io::Error::other)?;
        Ok(Manager {
            conf: Config::default(),
            engine: Engine::default(),
            ifaces: Ifaces::default(),
            gre: BTreeMap::new(),
            rib,
            me,
            tunnels: Tunnels::new()?,
            netlink: Netlink::route()?,
            neighbors: Netlink::neighbors()?,
            nflog: [None, None],
            vici: Link::default(),
            vici_reader: vici::Reader::default(),
            events: Link::default(),
            event_text: vec![],
            debug: BTreeSet::new(),
            dirty: None,
            waits: ctx.takes_over(),
        })
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        self.ifaces.update(&ev);
        match ev {
            RibEvent::Synced(SYNC) => {
                self.waits = false;
                return self.apply(now);
            }
            RibEvent::Interface(i) => self.look_at(i.ifindex),
            RibEvent::InterfaceGone { ifindex, .. } => drop(self.gre.remove(&ifindex)),
            RibEvent::Redistribute { vrf, routes } => {
                if vrf == VrfId::DEFAULT {
                    self.engine.redistributed(&routes, now);
                    self.act();
                }
                return;
            }
            _ => return,
        }
        self.dirty = self.dirty.or(Some(now));
    }

    fn input(&mut self, i: Input, now: Instant) {
        let Input::Resolved { ifindex, id, addrs } = i;
        self.engine.resolved(ifindex, id, addrs, now);
        self.act();
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        let read = |fd, token| Watch { fd, token, write: false };
        out.extend([read(self.tunnels.fd(), 0), read(self.neighbors.fd(), 1)]);
        out.extend(self.nflog.iter().enumerate().filter_map(|(i, n)| Some(read(n.as_ref()?.1.fd(), 2 + i as u64))));
        out.extend(self.vici.watch(4));
        out.extend(self.events.watch(5));
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let port = self.netlink.port;
        for _ in 0..BURST {
            let r = match token {
                0 => {
                    let mut buf = [0; 4096];
                    self.tunnels.recv(&mut buf).map(|m| {
                        m.map(|(n, ifindex, from)| {
                            if let Some(from) = from {
                                self.engine.receive(ifindex, from, &buf[..n], now);
                            }
                        })
                    })
                }
                1 => self.neighbors.read_neighbors(port).map(|v| {
                    v.map(|v| {
                        for n in v {
                            let k = (n.ifindex, n.addr);
                            self.engine.neighbor_state(&k, n.asking, n.reachable, now);
                            if let Some(a) = n.nbma {
                                self.engine.neighbor_at(&k, a);
                            }
                        }
                    })
                }),
                2 | 3 => {
                    let Some((_, s)) = &self.nflog[token as usize - 2] else { break };
                    s.read().map(|v| {
                        v.map(|v| {
                            for p in v {
                                if token == 2 {
                                    self.engine.redirect(p.input, &p.packet);
                                } else {
                                    self.engine.multicast(p.output, &p.packet);
                                }
                            }
                        })
                    })
                }
                4 => {
                    self.read_vici(now);
                    Ok(None)
                }
                _ => {
                    self.read_events(now);
                    Ok(None)
                }
            };
            match r {
                Ok(Some(())) => {}
                Ok(None) => break,
                // The interface is down, or too much came at once.
                Err(e) => {
                    debug!("receiving: {e}");
                    break;
                }
            }
        }
        self.act();
    }

    fn deadline(&self) -> Option<Instant> {
        let retry = |l: &Link| l.retry.filter(|_| l.sock.is_none());
        self.engine.deadline().into_iter().chain(self.dirty.filter(|_| !self.waits)).chain(retry(&self.vici)).chain(retry(&self.events).filter(|_| self.conf.event_socket.is_some())).min()
    }

    fn tick(&mut self, now: Instant) {
        if !self.waits && self.dirty.take().is_some() {
            self.refresh(now);
        }
        self.connect(now);
        self.engine.tick(now);
        self.act();
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let ["debug", "nhrp", what] = w[..] else { return self.conf.configure(l) };
        let all = if what == "all" { &DEBUGS[..] } else { &[what][..] };
        if !all.iter().all(|x| DEBUGS.contains(x)) {
            return Err(CmdError::Unknown);
        }
        for x in all {
            if no {
                self.debug.remove(*x);
            } else {
                self.debug.insert(x.to_string());
            }
        }
        Ok(())
    }

    fn apply(&mut self, now: Instant) {
        if self.waits {
            return;
        }
        self.engine.debug.clone_from(&self.debug);
        if self.engine.ask != self.conf.event_socket.is_some() {
            self.engine.ask = !self.engine.ask;
            self.events = Link::default();
        }
        self.sockets();
        self.connect(now);
        self.refresh(now);
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        if self.debug.len() == DEBUGS.len() {
            o += "debug nhrp all\n";
        } else {
            self.debug.iter().for_each(|d| putln!(o, "debug nhrp {d}"));
        }
        o + &self.conf.config()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let r = answer(&mut self.engine, &self.debug, line, now);
        self.act();
        r
    }

    fn stop(&mut self, why: Stop, _now: Instant) {
        // Over a restart the kernel goes on with what it has.
        if why == Stop::Shutdown {
            self.engine.stop();
            self.act();
        }
    }

    const HANDOVER: u32 = 1;

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }

    fn export(&mut self, to: &mut ToNext, _now: Instant) -> Result<(), String> {
        self.write(to).map_err(|e| e.to_string())
    }

    fn adopt(&mut self, from: &mut In, now: Instant) -> Result<(), String> {
        self.read(from, now).map_err(|e| e.to_string())
    }

    fn go(&mut self, now: Instant) {
        if self.rib.sync(SYNC).is_err() {
            self.waits = false;
            self.apply(now);
        }
    }
}

fn answer(e: &mut Engine, debug: &BTreeSet<String>, line: &str, now: Instant) -> Result<String, CmdError> {
    let w: Vec<&str> = line.split(' ').collect();
    let (w, json) = strip(&w, "json");
    match w[..] {
        ["show", "debugging"] | ["show", "debugging", "nhrp"] => {
            let mut o = String::from("NHRP debugging status:\n");
            debug.iter().for_each(|d| putln!(o, "  NHRP {d} debugging is on"));
            Ok(o)
        }
        ["show", ip @ ("ip" | "ipv6"), "nhrp", ref w @ ..] => {
            let what = match w {
                [] => "cache",
                [x] => x,
                _ => return Err(CmdError::Unknown),
            };
            let (o, j) = e.show(what, ip == "ipv6").ok_or(CmdError::Unknown)?;
            show(json, || j, || o)
        }
        ["show", "dmvpn"] => {
            let (o, j) = e.show_dmvpn();
            show(json, || j, || o)
        }
        ["clear", ip @ ("ip" | "ipv6"), "nhrp", what @ ("cache" | "shortcut")] => {
            let v6 = ip == "ipv6";
            let n = if what == "cache" { e.clear_cache(v6, now) } else { e.clear_shortcuts(v6, now) };
            Ok(if n == 0 { "% No entries\n".into() } else { format!("% {n} entries cleared\n") })
        }
        _ => Err(CmdError::Unknown),
    }
}
