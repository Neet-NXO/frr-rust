//! Owns the sockets and connects the engines to the rest of the router.

use crate::config::{Config, Id};
use crate::engine::{Engine, Out};
use crate::packet::{GROUP, PROTOCOL};
use crate::show::Which;
use filter::Filters;
use module_api::handover::{maybe_time, In, Out as Handover};
use module_api::{debug, warn, CmdError, Command, ConfigLine, Context, Section, Stop};
use proto_rt::sock::strip_ipv4;
use proto_rt::{put, putln, Handle, Ifaces, News, Protocol, Rng, SendOpt, Sock, Timers, Watch};
use rib_api::{Proto, RibClient, RibEvent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Packets read before others get a turn.
const BURST: usize = 256;
const RETRY: Duration = Duration::from_secs(10);
/// After a crash all neighbors have told their routes by then. What the RIB has from before
/// and is not among them goes.
const SWEEP: Duration = Duration::from_secs(60);

const KINDS: [&str; 8] = ["ack", "hello", "query", "reply", "request", "siaquery", "siareply", "update"];
const DIRS: [&str; 2] = ["send", "recv"];

/// A process whose VRF exists. Like [`Engine`], it is a format for new processes, as is
/// [`Common`]. The socket goes with it.
#[derive(Serialize, Deserialize)]
struct Running {
    vrf: String,
    engine: Engine,
    #[serde(skip)]
    sock: Option<Sock>,
    #[serde(skip)]
    token: u64,
    joined: BTreeSet<u32>,
}

/// What all processes have in common.
#[derive(Serialize, Deserialize)]
struct Common {
    ifaces: Ifaces,
    #[serde(default, with = "maybe_time")]
    sweep: Option<Instant>,
}

pub struct Manager {
    conf: Config,
    filters: Arc<Filters>,
    /// Still being changed.
    new_filters: Filters,
    debug: Arc<BTreeSet<String>>,
    ifaces: Ifaces,
    running: BTreeMap<Id, Running>,
    rib: Arc<dyn RibClient>,
    subscribed: BTreeSet<Proto>,
    dirty: Option<Instant>,
    retry: Timers<()>,
    next_token: u64,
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

const COMMANDS: &[Command] = {
    use Section::{Eigrp, Interface, Top};
    &[
        c(Top, "router eigrp (1-65535) [vrf NAME]", "Enhanced Interior Gateway Routing Protocol"),
        c(Top, "debug eigrp packets <siaquery|siareply|ack|hello|query|reply|request|update|all> [<send|receive>]", "Log EIGRP packets"),
        c(Top, "debug eigrp transmit <send|recv|all>", "Log all EIGRP packets"),
        c(Eigrp, "eigrp router-id A.B.C.D", "Router ID"),
        c(Eigrp, "passive-interface IFNAME", "No neighbors on this interface"),
        c(Eigrp, "timers active-time <(1-65535)|disabled>", "Seconds that neighbors may take to answer"),
        c(Eigrp, "variance (1-128)", "Also use paths that are so many times longer"),
        c(Eigrp, "maximum-paths (1-32)", "Paths to use at the same time"),
        c(Eigrp, "metric weights (0-255) (0-255) (0-255) (0-255) (0-255) [(0-255)]", "What counts in distances: K1 to K6"),
        c(Eigrp, "network A.B.C.D/M", "Run EIGRP on interfaces with such addresses"),
        c(Eigrp, "neighbor A.B.C.D", "Talk to this neighbor by unicast"),
        c(Eigrp, "distribute-list [prefix] NAME <in|out> [IFNAME]", "Filter routes"),
        c(Eigrp, "redistribute <kernel|connected|static|rip|ospf|isis|bgp|nhrp|babel|openfabric> [metric (1-4294967295) (0-4294967295) (0-255) (1-255) (1-65535)]", "Advertise other routes"),
        c(Interface, "delay (1-16777215)", "Delay in tens of microseconds, for EIGRP"),
        c(Interface, "eigrp bandwidth (1-10000000)", "Bandwidth in kbit/s"),
        c(Interface, "ip hello-interval eigrp (1-65535)", "Seconds between hellos"),
        c(Interface, "ip hold-time eigrp (1-65535)", "Seconds that neighbors wait for a hello"),
        c(Interface, "ip summary-address eigrp (1-65535) A.B.C.D/M", "Advertise a summary instead of its parts"),
        c(Interface, "ip authentication mode eigrp (1-65535) <md5|hmac-sha-256>", "Sign packets"),
        c(Interface, "ip authentication key-chain eigrp (1-65535) NAME", "Keys to sign with"),
        x("show ip eigrp [vrf NAME] topology [<all-links|A.B.C.D|A.B.C.D/M>]", "Topology table"),
        x("show ip eigrp [vrf NAME] interfaces [IFNAME] [detail]", "Interfaces that run EIGRP"),
        x("show ip eigrp [vrf NAME] neighbors [IFNAME] [detail]", "Neighbors"),
        x("show debugging eigrp", "What is being logged"),
        x("clear ip eigrp [vrf NAME] neighbors [<IFNAME|A.B.C.D>] [soft]", "Reset neighbors, or exchange routes again"),
    ]
};

#[derive(Debug, PartialEq)]
enum What<'a> {
    Topology(Which),
    Interfaces(Option<&'a str>, bool),
    Neighbors(Option<&'a str>, bool),
    Clear(Option<&'a str>, bool),
}

#[derive(Debug, PartialEq)]
enum Exec<'a> {
    Debugging,
    /// VRF, or all.
    Do(&'a str, What<'a>),
}

fn parse(line: &str) -> Result<Exec<'_>, CmdError> {
    let w: Vec<&str> = line.split(' ').collect();
    let (verb, w) = match w[..] {
        ["show", "debugging"] | ["show", "debugging", "eigrp"] => return Ok(Exec::Debugging),
        [v, "ip", "eigrp", ref w @ ..] => (v, w),
        _ => return Err(CmdError::Unknown),
    };
    let (vrf, w) = match w {
        ["vrf", v, w @ ..] => (*v, w),
        w => ("default", w),
    };
    let split = |last: &str| -> Result<(Option<&str>, bool), CmdError> {
        match w[1..] {
            [] => Ok((None, false)),
            [a] if a == last => Ok((None, true)),
            [a] => Ok((Some(a), false)),
            [a, b] if b == last => Ok((Some(a), true)),
            _ => Err(CmdError::Unknown),
        }
    };
    let what = match (verb, w) {
        ("show", ["topology"]) => What::Topology(Which::Usable),
        ("show", ["topology", "all-links"]) => What::Topology(Which::AllLinks),
        ("show", ["topology", a]) if a.contains('/') => What::Topology(Which::Exactly(proto_rt::cli::parse(a, "prefix")?)),
        ("show", ["topology", a]) => What::Topology(Which::Address(proto_rt::cli::parse(a, "IPv4 address")?)),
        ("show", ["interfaces" | "interface", ..]) => split("detail").map(|(a, b)| What::Interfaces(a, b))?,
        ("show", ["neighbors", ..]) => split("detail").map(|(a, b)| What::Neighbors(a, b))?,
        ("clear", ["neighbors", ..]) => split("soft").map(|(a, b)| What::Clear(a, b))?,
        _ => return Err(CmdError::Unknown),
    };
    Ok(Exec::Do(vrf, what))
}

const DISABLED: &str = " EIGRP Routing Process not enabled\n";

impl Manager {
    fn open(vrf: &str) -> io::Result<Sock> {
        let s = Sock::raw(false, PROTOCOL)?.ttl(1)?.multicast_loop(false)?;
        let s = s.control_traffic()?.buffers(1 << 20)?;
        if vrf == "default" { Ok(s) } else { s.device(vrf) }
    }

    /// Bring instances, sockets and engines in line with everything else.
    fn refresh(&mut self, now: Instant) {
        if !self.works {
            return self.subscribe(false);
        }
        let vrfs: BTreeMap<Id, _> = self.conf.instances.keys().filter_map(|n| Some((n.clone(), self.ifaces.vrf(&n.1)?))).collect();
        let gone: Vec<Id> = self.running.iter().filter(|(n, r)| vrfs.get(*n) != Some(&r.engine.vrf)).map(|(n, _)| n.clone()).collect();
        for n in &gone {
            if let Some(mut r) = self.running.remove(n) {
                r.engine.stop();
                self.carry_out(&mut r);
                let _ = self.rib.flush(Some(r.engine.vrf));
            }
        }
        // Another one in the same VRF has lost its routes with that.
        for n in &gone {
            self.running.retain(|k, _| k.1 != n.1);
        }
        let mut fresh = false;
        for (n, id) in vrfs {
            let r = self.running.entry(n.clone()).or_insert_with(|| {
                self.next_token += 1;
                fresh = true;
                Running { vrf: n.1.clone(), engine: Engine::new(n.0, id, Rng::from_system()), sock: None, token: self.next_token, joined: BTreeSet::new() }
            });
            if r.sock.is_none() {
                match Self::open(&n.1) {
                    Ok(s) => r.sock = Some(s),
                    Err(e) => {
                        warn!("eigrp: opening a socket: {e}; trying again");
                        self.retry.set((), now + RETRY);
                        continue;
                    }
                }
            }
            r.engine.debug = self.debug.clone();
            r.engine.configure(&self.conf.instances[&n], &self.filters, &self.ifaces, &self.conf.ifs, now);
            self.act(&n);
        }
        self.subscribe(fresh);
    }

    /// Have the routes that are to be redistributed sent, all of them again if some are new.
    fn subscribe(&mut self, again: bool) {
        let want: BTreeSet<Proto> = self.conf.instances.values().flat_map(|i| i.redistribute.keys().copied()).collect();
        if want != self.subscribed || (again && !want.is_empty()) {
            let s = |redistribute| rib_api::Subscription { interfaces: true, vrfs: true, redistribute, ..Default::default() };
            if again && !self.subscribed.is_empty() {
                let _ = self.rib.subscribe(s(vec![]));
            }
            let _ = self.rib.subscribe(s(want.iter().copied().collect()));
            self.subscribed = want;
        }
    }

    fn act(&mut self, id: &Id) {
        if let Some(mut r) = self.running.remove(id) {
            self.carry_out(&mut r);
            self.running.insert(id.clone(), r);
        }
    }

    fn carry_out(&self, r: &mut Running) {
        for o in std::mem::take(&mut r.engine.out) {
            if let Out::Routes(b) = o {
                let _ = self.rib.submit(b);
                continue;
            }
            let Some(s) = &r.sock else { continue };
            match o {
                Out::Routes(_) => {}
                Out::Join { ifindex, on: true } => {
                    if let Err(e) = s.join(GROUP.into(), ifindex) {
                        warn!("eigrp: joining the group on {}: {e}", self.ifaces.name(ifindex));
                    }
                    r.joined.insert(ifindex);
                }
                Out::Join { ifindex, on: false } => {
                    if r.joined.remove(&ifindex) {
                        let _ = s.leave(GROUP.into(), ifindex);
                    }
                }
                Out::Send { ifindex, src, to, data } => {
                    let to = SocketAddr::new(to.unwrap_or(GROUP).into(), 0);
                    if let Err(e) = s.send(&data, to, SendOpt { src: Some(src.into()), ifindex, ttl: None }) {
                        debug!("eigrp: sending to {} on {}: {e}", to.ip(), self.ifaces.name(ifindex));
                    }
                }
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
            r.engine.done(now);
        }
        self.ifaces = news.ifaces;
        self.refresh(now);
    }

    fn debugging(&self) -> String {
        let mut o = String::from("EIGRP debugging status:\n");
        for (kind, dir) in self.debugged() {
            match dir {
                Some("recv") if kind != "transmit" => putln!(o, "  EIGRP packet {kind} receive debugging is on"),
                Some(d) => putln!(o, "  EIGRP packet {kind} {d} debugging is on"),
                None => putln!(o, "  EIGRP packet {kind} debugging is on"),
            }
        }
        o
    }

    /// Kinds of packets, and the direction unless it is both.
    fn debugged(&self) -> Vec<(&'static str, Option<&'static str>)> {
        let mut v = vec![];
        for k in KINDS.into_iter().chain(["transmit"]) {
            let on: Vec<&str> = DIRS.into_iter().filter(|d| self.debug.contains(&format!("{k} {d}"))).collect();
            match on[..] {
                [] => {}
                [d] => v.push((k, Some(d))),
                _ => v.push((k, None)),
            }
        }
        v
    }

    fn run(&mut self, id: &Id, w: &What, now: Instant) -> String {
        let Some(r) = self.running.get_mut(id) else { return DISABLED.into() };
        let e = &mut r.engine;
        match w {
            What::Topology(w) => e.show_topology(*w),
            What::Interfaces(i, d) => e.show_interfaces(*i, *d),
            What::Neighbors(i, d) => e.show_neighbors(*i, *d, now),
            What::Clear(who, soft) => {
                let addr = who.and_then(|w| w.parse().ok());
                let ifindex = match who.filter(|_| addr.is_none()) {
                    None => None,
                    Some(n) => match e.links.values().find(|l| l.info.name == n) {
                        Some(l) => Some(l.info.ifindex),
                        None => return format!(" Interface ({n}) doesn't exist\n"),
                    },
                };
                let done = e.clear(ifindex, addr, *soft, now);
                let mut o = String::new();
                for n in &done {
                    let what = if *soft { "is resync: manually cleared" } else { "is down: manually cleared" };
                    putln!(o, "Neighbor {} ({}) {what}", n.1, e.name(n.0));
                }
                if done.is_empty() && addr.is_some() {
                    o += "Neighbor with entered address doesn't exists.\n";
                }
                self.act(id);
                o
            }
        }
    }
}

impl Protocol for Manager {
    type Input = ();
    const NAME: &'static str = "eigrp";
    const COMMANDS: &'static [Command] = COMMANDS;
    const MIB: Option<&'static [u32]> = Some(crate::mib::ROOT);

    fn mib(&self, now: Instant, o: &mut proto_rt::mib::Objects) {
        for ((_, vrf), r) in &self.running {
            r.engine.mib(vrf, now, o);
        }
    }

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || (l.path.is_empty() && l.words().1.starts_with(&["debug", "eigrp"]))
    }
    fn runs(l: &ConfigLine) -> bool {
        l.top().starts_with(&["router", "eigrp"])
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        match parse(line)? {
            Exec::Debugging => Err(CmdError::Unknown),
            Exec::Do(..) => Ok(DISABLED.into()),
        }
    }

    fn new(ctx: Context, me: Handle<()>) -> io::Result<Self> {
        let rib = ctx.connect_rib(Proto::Eigrp, me.rib_sink()).map_err(io::Error::other)?;
        rib.subscribe(rib_api::Subscription { interfaces: true, vrfs: true, ..Default::default() }).map_err(io::Error::other)?;
        let works = !ctx.takes_over();
        if works {
            rib.will_sweep(None).map_err(io::Error::other)?;
        }
        Ok(Manager {
            conf: Config::default(),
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
                    routes.iter().for_each(|x| r.engine.redistributed(x.prefix, x.proto, x.route.as_ref(), now));
                    r.engine.done(now);
                }
                self.running.keys().cloned().collect::<Vec<_>>().iter().for_each(|n| self.act(n));
            }
            ev => {
                self.ifaces.update(&ev);
                self.dirty = self.dirty.or(Some(now));
            }
        }
    }

    fn input(&mut self, _: (), _: Instant) {}

    fn watches(&self, out: &mut Vec<Watch>) {
        out.extend(self.running.values().filter_map(|r| Some(Watch { fd: r.sock.as_ref()?.fd(), token: r.token, write: false })));
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let Some(id) = self.running.iter().find(|r| r.1.token == token).map(|r| r.0.clone()) else { return };
        let mut buf = [0; 9100];
        for _ in 0..BURST {
            let Some(r) = self.running.get_mut(&id) else { break };
            match r.sock.as_ref().map_or(Ok(None), |s| s.recv(&mut buf)) {
                Ok(Some(m)) => {
                    let multicast = m.dst.is_some_and(|d| d.is_multicast());
                    if let (IpAddr::V4(src), Some((_, p))) = (m.src.ip(), strip_ipv4(&buf[..m.len])) {
                        r.engine.receive(src, m.ifindex, multicast, p, now);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    debug!("eigrp: receiving: {e}");
                    break;
                }
            }
            // Neighbors wait for confirmations before they send more.
            self.act(&id);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.running.values().filter_map(|r| r.engine.deadline()).chain(self.dirty).chain(self.retry.next()).chain(self.sweep).min()
    }

    fn tick(&mut self, now: Instant) {
        if self.dirty.take().is_some() | self.retry.pop(now).is_some() {
            self.refresh(now);
        }
        if self.sweep.is_some_and(|t| t <= now) {
            self.sweep = None;
            let _ = self.rib.sweep();
        }
        for n in self.running.keys().cloned().collect::<Vec<_>>() {
            if let Some(r) = self.running.get_mut(&n) {
                r.engine.tick(now);
            }
            self.act(&n);
        }
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        match self.new_filters.configure(l) {
            Err(CmdError::Unknown) => {}
            r => return r,
        }
        let (no, w) = l.words();
        let ["debug", "eigrp", ref w @ ..] = w[..] else { return self.conf.configure(l) };
        // `packet` is how FRR writes it.
        let w = if w.last() == Some(&"detail") { &w[..w.len() - 1] } else { w };
        // `packets all` in FRR also leads to these: two kinds without a name, one that does not
        // exist here, and one spelled differently.
        let w = match w {
            ["packet"] | ["packet", "probe"] => return Ok(()),
            ["packet", "SIA", "query"] => &["packet", "siaquery"][..],
            w => w,
        };
        let (kinds, dir): (&[&str], &[&str]) = match w {
            ["packets" | "packet", "all"] => (&KINDS, &[]),
            ["packets" | "packet", "all", d] => (&KINDS, &[d]),
            ["packets" | "packet", k] => (&[k], &[]),
            ["packets" | "packet", k, d] => (&[k], &[d]),
            ["transmit", "all"] => (&["transmit"], &[]),
            ["transmit", d] => (&["transmit"], &[d]),
            _ => return Err(CmdError::Unknown),
        };
        let dirs: &[&str] = match dir {
            [] => &DIRS,
            ["send"] => &DIRS[..1],
            ["receive" | "recv"] => &DIRS[1..],
            _ => return Err(CmdError::Unknown),
        };
        if kinds.iter().any(|k| !KINDS.contains(k) && *k != "transmit") {
            return Err(CmdError::Unknown);
        }
        let d = Arc::make_mut(&mut self.debug);
        for (k, dir) in kinds.iter().flat_map(|k| dirs.iter().map(move |d| (k, d))) {
            if no {
                d.remove(&format!("{k} {dir}"));
            } else {
                d.insert(format!("{k} {dir}"));
            }
        }
        Ok(())
    }

    fn apply(&mut self, now: Instant) {
        if self.new_filters != *self.filters {
            self.filters = Arc::new(self.new_filters.clone());
        }
        self.refresh(now);
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        for (k, d) in self.debugged() {
            match (k, d) {
                ("transmit", d) => putln!(o, "debug eigrp transmit {}", d.unwrap_or("all")),
                (k, None) => putln!(o, "debug eigrp packets {k}"),
                (k, Some(d)) => putln!(o, "debug eigrp packets {k} {}", if d == "recv" { "receive" } else { d }),
            }
        }
        o + &self.conf.config()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let (vrf, what) = match parse(line)? {
            Exec::Debugging => return Ok(self.debugging()),
            Exec::Do(v, w) => (v, w),
        };
        let all: Vec<Id> = self.conf.instances.keys().filter(|k| vrf == "all" || k.1 == vrf).cloned().collect();
        if all.is_empty() {
            return Ok(DISABLED.into());
        }
        let mut o = String::new();
        for id in all {
            if vrf == "all" {
                put!(o, "VRF {}:\n", id.1);
            }
            o += &self.run(&id, &what, now);
        }
        Ok(o)
    }

    const HANDOVER: u32 = 1;
    /// Neighbors get hellos meanwhile, and send again what is not acknowledged.
    const HANDOVER_LIMIT: Duration = Duration::from_secs(10);
    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }
    fn export(&mut self, to: &mut Handover, now: Instant) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        if self.dirty.take().is_some() {
            self.refresh(now);
        }
        to.put("common", &Common { ifaces: self.ifaces.clone(), sweep: self.sweep }).map_err(e)?;
        for r in self.running.values() {
            to.put_with("instance", r, r.sock.as_ref().map(|s| s.as_fd()).as_slice()).map_err(e)?;
        }
        Ok(())
    }
    fn overlap_deadline(&self) -> Option<Instant> {
        self.running.values().filter_map(|r| r.engine.next_hello()).min()
    }
    fn overlap(&mut self, now: Instant) {
        self.running.values_mut().for_each(|r| r.engine.hellos(now));
        self.running.keys().cloned().collect::<Vec<_>>().iter().for_each(|n| self.act(n));
    }
    fn adopt(&mut self, from: &mut In, now: Instant) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        while let Some(mut r) = from.next().map_err(e)? {
            match r.kind() {
                "common" => {
                    let c: Common = r.get().map_err(e)?;
                    (self.ifaces, self.sweep) = (c.ifaces, c.sweep);
                }
                "instance" => {
                    let mut i: Running = r.get().map_err(e)?;
                    let id = (i.engine.asn, i.vrf.clone());
                    let conf = self.conf.instances.get(&id).ok_or("a process that is not configured")?;
                    i.engine.debug = self.debug.clone();
                    i.engine.adopt(conf, &self.filters, &self.ifaces, &self.conf.ifs, &i.joined);
                    i.sock = r.fds.pop().map(|f| Sock::from_fd(f, false, i.engine.vrf.0));
                    if i.sock.is_none() {
                        self.retry.set((), now + RETRY);
                    }
                    self.next_token += 1;
                    i.token = self.next_token;
                    self.running.insert(id, i);
                }
                _ => r.unknown().map_err(e)?,
            }
        }
        Ok(())
    }
    fn go(&mut self, now: Instant) {
        self.works = true;
        if self.running.is_empty() || self.rib.sync(0).is_err() {
            self.catch_up(now);
        }
    }

    fn stop(&mut self, why: Stop, _now: Instant) {
        if why == Stop::Restart {
            return;
        }
        for n in self.running.keys().cloned().collect::<Vec<_>>() {
            if let Some(r) = self.running.get_mut(&n) {
                r.engine.stop();
            }
            self.act(&n);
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

    #[test]
    fn commands() {
        let ok = |l| parse(l).unwrap();
        assert_eq!(ok("show ip eigrp topology"), Exec::Do("default", What::Topology(Which::Usable)));
        assert_eq!(ok("show ip eigrp vrf RED topology all-links"), Exec::Do("RED", What::Topology(Which::AllLinks)));
        assert_eq!(ok("show ip eigrp topology 10.0.0.1"), Exec::Do("default", What::Topology(Which::Address("10.0.0.1".parse().unwrap()))));
        assert_eq!(ok("show ip eigrp topology 10.0.0.0/8"), Exec::Do("default", What::Topology(Which::Exactly("10.0.0.0/8".parse().unwrap()))));
        assert_eq!(ok("show ip eigrp neighbors"), Exec::Do("default", What::Neighbors(None, false)));
        assert_eq!(ok("show ip eigrp neighbors detail"), Exec::Do("default", What::Neighbors(None, true)));
        assert_eq!(ok("show ip eigrp interfaces eth0"), Exec::Do("default", What::Interfaces(Some("eth0"), false)));
        assert_eq!(ok("show ip eigrp interfaces eth0 detail"), Exec::Do("default", What::Interfaces(Some("eth0"), true)));
        assert_eq!(ok("clear ip eigrp neighbors eth0 soft"), Exec::Do("default", What::Clear(Some("eth0"), true)));
        assert_eq!(ok("show debugging eigrp"), Exec::Debugging);
        for l in ["show ip eigrp", "show ip rip", "clear ip eigrp topology", "show ip eigrp neighbors a b", "show ip eigrp topology x"] {
            assert!(parse(l).is_err(), "{l}");
        }
    }
}
