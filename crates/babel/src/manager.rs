//! Owns the socket and connects the engine to the rest of the router.

use crate::config::Config;
use crate::engine::{Engine, Out};
use crate::packet::{GROUP, PORT};
use crate::show::{self, Which};
use filter::Filters;
use module_api::handover::{maybe_time, In, Out as Handover};
use module_api::{debug, warn, CmdError, Command, ConfigLine, Context, Section, Stop};
use proto_rt::{putln, Handle, Ifaces, News, Protocol, Rng, SendOpt, Sock, Timers, Watch};
use rib_api::{Proto, RibClient, RibEvent, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddrV6};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Packets read before others get a turn.
const BURST: usize = 256;
const RETRY: Duration = Duration::from_secs(10);
/// After a crash all neighbors have told their routes by then. What the RIB has from before
/// and is not among them goes.
const SWEEP: Duration = Duration::from_secs(60);
/// As in FRR, there is only one instance.
const VRF: VrfId = VrfId::DEFAULT;

const KINDS: [&str; 6] = ["common", "kernel", "filter", "timeout", "interface", "route"];

/// Like [`Engine`], it is a format for new processes, as is [`Common`]. The socket goes with it.
#[derive(Serialize, Deserialize)]
struct Running {
    engine: Engine,
    #[serde(skip)]
    sock: Option<Sock>,
    joined: BTreeSet<u32>,
}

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
    running: Option<Running>,
    rib: Arc<dyn RibClient>,
    subscribed: BTreeSet<Proto>,
    dirty: Option<Instant>,
    retry: Timers<()>,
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
    use Section::{Babel, Interface, Top};
    &[
        c(Top, "router babel", "Babel, for wired and wireless networks"),
        c(Top, "debug babel <common|kernel|filter|timeout|interface|route|all>", "Log what Babel does"),
        c(Babel, "network IFNAME", "Run Babel on this interface"),
        c(Babel, "redistribute <ipv4|ipv6> <kernel|connected|static|rip|ripng|ospf|ospf6|isis|bgp|nhrp|eigrp|openfabric>", "Announce other routes"),
        c(Babel, "distribute-list [prefix] NAME <in|out> [IFNAME]", "Filter IPv4 routes"),
        c(Babel, "ipv6 distribute-list [prefix] NAME <in|out> [IFNAME]", "Filter IPv6 routes"),
        c(Babel, "babel diversity", "Prefer routes that change between radio channels"),
        c(Babel, "babel diversity-factor (1-256)", "Of 256: how much of the cost counts on another channel"),
        c(Babel, "babel resend-delay (20-655340)", "Milliseconds before something important is repeated"),
        c(Babel, "babel smoothing-half-life (0-65534)", "Seconds after which half of a change of a metric counts"),
        c(Interface, "babel <wired|wireless>", "Kind of network"),
        c(Interface, "babel split-horizon", "Do not announce routes where they come from"),
        c(Interface, "babel hello-interval (20-655340)", "Milliseconds between hellos"),
        c(Interface, "babel update-interval (20-655340)", "Milliseconds between full updates"),
        c(Interface, "babel rxcost (1-65534)", "Cost to receive here"),
        c(Interface, "babel enable-timestamps", "Measure round trip times"),
        c(Interface, "babel rtt-decay (1-256)", "Of 256: weight of the latest round trip time"),
        c(Interface, "babel rtt-min (1-65535)", "Milliseconds from which on round trips cost"),
        c(Interface, "babel rtt-max (1-65535)", "Milliseconds from which on they cost the most"),
        c(Interface, "babel max-rtt-penalty (0-65535)", "The most that they cost"),
        c(Interface, "babel channel <(1-254)|interfering|noninterfering>", "Radio channel"),
        x("show babel interface [IFNAME]", "Interfaces"),
        x("show babel neighbor [IFNAME]", "Neighbors"),
        x("show babel route [<A.B.C.D|A.B.C.D/M|X:X::X:X|X:X::X:X/M>]", "Routes"),
        x("show babel parameters", "Settings of the instance"),
        x("show debugging babel", "What is being logged"),
    ]
};

#[derive(Debug, PartialEq)]
enum Exec<'a> {
    Debugging,
    Interfaces(Option<&'a str>),
    Neighbors(Option<&'a str>),
    Routes(Which),
    Parameters,
}

fn parse(line: &str) -> Result<Exec<'_>, CmdError> {
    let w: Vec<&str> = line.split(' ').collect();
    Ok(match w[..] {
        ["show", "debugging"] | ["show", "debugging", "babel"] => Exec::Debugging,
        ["show", "babel", "interface"] => Exec::Interfaces(None),
        ["show", "babel", "interface", i] => Exec::Interfaces(Some(i)),
        ["show", "babel", "neighbor"] => Exec::Neighbors(None),
        ["show", "babel", "neighbor", i] => Exec::Neighbors(Some(i)),
        ["show", "babel", "route"] => Exec::Routes(Which::All),
        ["show", "babel", "route", p] if p.contains('/') => Exec::Routes(Which::Exactly(proto_rt::cli::parse(p, "prefix")?)),
        ["show", "babel", "route", a] => Exec::Routes(Which::Address(proto_rt::cli::parse(a, "address")?)),
        ["show", "babel", "parameters"] => Exec::Parameters,
        _ => return Err(CmdError::Unknown),
    })
}

const DISABLED: &str = "Babel is not running\n";

impl Manager {
    fn open() -> io::Result<Sock> {
        Sock::udp(true)?.reuse()?.ttl(1)?.multicast_loop(false)?.control_traffic()?.buffers(1 << 20)?.port(PORT)
    }

    /// Bring socket and engine in line with everything else.
    fn refresh(&mut self, now: Instant) {
        if !self.works {
            return self.subscribe(false);
        }
        let Some(conf) = &self.conf.instance else {
            if let Some(r) = &mut self.running {
                r.engine.stop();
                self.act();
                self.running = None;
                let _ = self.rib.flush(Some(VRF));
            }
            return self.subscribe(false);
        };
        let fresh = self.running.is_none();
        let r = self.running.get_or_insert_with(|| Running { engine: Engine::new(VRF, Rng::from_system(), now), sock: None, joined: BTreeSet::new() });
        if r.sock.is_none() {
            match Self::open() {
                Ok(s) => r.sock = Some(s),
                Err(e) => {
                    warn!("babel: opening a socket: {e}; trying again");
                    self.retry.set((), now + RETRY);
                }
            }
        }
        if r.sock.is_some() {
            r.engine.debug = self.debug.clone();
            r.engine.configure(conf, &self.filters, &self.ifaces, &self.conf.ifs, now);
        }
        self.act();
        self.subscribe(fresh);
    }

    /// Have the routes that are to be redistributed sent, all of them again for a new engine.
    fn subscribe(&mut self, again: bool) {
        let want: BTreeSet<Proto> = self.conf.instance.iter().flat_map(|i| i.redistribute.iter().map(|r| r.1)).collect();
        if want != self.subscribed || (again && !want.is_empty()) {
            let s = |redistribute| rib_api::Subscription { interfaces: true, vrfs: true, redistribute, ..Default::default() };
            if again && !self.subscribed.is_empty() {
                let _ = self.rib.subscribe(s(vec![]));
            }
            let _ = self.rib.subscribe(s(want.iter().copied().collect()));
            self.subscribed = want;
        }
    }

    /// For a successor: from now on, what the RIB has told this process counts.
    fn catch_up(&mut self, now: Instant) {
        let Some(news) = self.news.take() else { return };
        if let Some(r) = &mut self.running {
            for (p, proto, a) in news.changes(VRF, r.engine.foreign().collect::<Vec<_>>()) {
                r.engine.redistributed(p, proto, a, now);
            }
        }
        self.ifaces = news.ifaces;
        self.refresh(now);
    }

    /// Do what the engine has asked for.
    fn act(&mut self) {
        let Some(r) = &mut self.running else { return };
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
                        warn!("babel: joining the group on {}: {e}", self.ifaces.name(ifindex));
                    }
                    r.joined.insert(ifindex);
                }
                Out::Join { ifindex, on: false } => {
                    if r.joined.remove(&ifindex) {
                        let _ = s.leave(GROUP.into(), ifindex);
                    }
                }
                Out::Send { ifindex, src, to, data } => {
                    let to = SocketAddrV6::new(to.unwrap_or(GROUP), PORT, 0, ifindex);
                    if let Err(e) = s.send(&data, to.into(), SendOpt { src: Some(src.into()), ifindex, ttl: None }) {
                        debug!("babel: sending to {} on {}: {e}", to.ip(), self.ifaces.name(ifindex));
                    }
                }
            }
        }
    }

    fn debugged(&self) -> impl Iterator<Item = &'static str> + '_ {
        let all = self.debug.len() == KINDS.len();
        KINDS.into_iter().filter(move |k| !all && self.debug.contains(*k)).chain(all.then_some("all"))
    }
}

impl Protocol for Manager {
    type Input = ();
    const NAME: &'static str = "babel";
    const COMMANDS: &'static [Command] = COMMANDS;

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || (l.path.is_empty() && l.words().1.starts_with(&["debug", "babel"]))
    }
    fn runs(l: &ConfigLine) -> bool {
        l.top().starts_with(&["router", "babel"])
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        match parse(line)? {
            Exec::Debugging => Err(CmdError::Unknown),
            _ => Ok(DISABLED.into()),
        }
    }

    fn new(ctx: Context, me: Handle<()>) -> io::Result<Self> {
        let rib = ctx.connect_rib(Proto::Babel, me.rib_sink()).map_err(io::Error::other)?;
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
            running: None,
            rib,
            subscribed: BTreeSet::new(),
            dirty: None,
            retry: Timers::default(),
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
                if let Some(r) = self.running.as_mut().filter(|_| vrf == VRF) {
                    routes.iter().for_each(|x| r.engine.redistributed(x.prefix, x.proto, x.route.as_ref(), now));
                }
                self.act();
            }
            ev => {
                self.ifaces.update(&ev);
                self.dirty = self.dirty.or(Some(now));
            }
        }
    }

    fn input(&mut self, _: (), _: Instant) {}

    fn watches(&self, out: &mut Vec<Watch>) {
        out.extend(self.running.iter().filter_map(|r| Some(Watch { fd: r.sock.as_ref()?.fd(), token: 0, write: false })));
    }

    fn ready(&mut self, _: u64, now: Instant) {
        let mut buf = [0; 9100];
        for _ in 0..BURST {
            let Some(r) = &mut self.running else { break };
            match r.sock.as_ref().map_or(Ok(None), |s| s.recv(&mut buf)) {
                Ok(Some(m)) => {
                    // Other ports are not of routers.
                    if let (IpAddr::V6(src), PORT) = (m.src.ip(), m.src.port()) {
                        r.engine.receive(src, m.ifindex, &buf[..m.len], now);
                    }
                }
                Ok(None) => {
                    r.engine.late = false;
                    break;
                }
                Err(e) => {
                    debug!("babel: receiving: {e}");
                    break;
                }
            }
        }
        self.act();
    }

    fn deadline(&self) -> Option<Instant> {
        self.running.iter().filter_map(|r| r.engine.deadline()).chain(self.dirty).chain(self.retry.next()).chain(self.sweep).min()
    }

    fn tick(&mut self, now: Instant) {
        if self.dirty.take().is_some() | self.retry.pop(now).is_some() {
            self.refresh(now);
        }
        if self.sweep.is_some_and(|t| t <= now) {
            self.sweep = None;
            let _ = self.rib.sweep();
        }
        if let Some(r) = &mut self.running {
            r.engine.tick(now);
        }
        self.act();
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        match self.new_filters.configure(l) {
            Err(CmdError::Unknown) => {}
            r => return r,
        }
        let (no, w) = l.words();
        let ["debug", "babel", kind] = w[..] else { return self.conf.configure(l) };
        let kinds = if kind == "all" { &KINDS[..] } else { &[kind] };
        if !kinds.iter().all(|k| KINDS.contains(k)) {
            return Err(CmdError::Unknown);
        }
        let d = Arc::make_mut(&mut self.debug);
        for k in kinds {
            if no {
                d.remove(*k);
            } else {
                d.insert(k.to_string());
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
        self.debugged().for_each(|k| putln!(o, "debug babel {k}"));
        o + &self.conf.config()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let e = self.running.as_ref().map(|r| &r.engine);
        Ok(match (parse(line)?, e) {
            (Exec::Debugging, _) => {
                let mut o = String::from("Babel debugging status:\n");
                self.debugged().for_each(|k| putln!(o, "  Babel {k} debugging is on"));
                o
            }
            (Exec::Interfaces(i), e) => show::interfaces(e, &self.ifaces, VRF, i),
            (_, None) => DISABLED.into(),
            (Exec::Neighbors(i), Some(e)) => e.show_neighbors(i, now),
            (Exec::Routes(w), Some(e)) => e.show_routes(w, now),
            (Exec::Parameters, Some(e)) => e.show_parameters(),
        })
    }

    const HANDOVER: u32 = 1;
    /// Neighbors get hellos meanwhile, and wait longer than that for the next update.
    const HANDOVER_LIMIT: Duration = Duration::from_secs(5);
    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }
    fn export(&mut self, to: &mut Handover, now: Instant) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        if self.dirty.take().is_some() {
            self.refresh(now);
        }
        to.put("common", &Common { ifaces: self.ifaces.clone(), sweep: self.sweep }).map_err(e)?;
        if let Some(r) = &self.running {
            to.put_with("instance", r, r.sock.as_ref().map(|s| s.as_fd()).as_slice()).map_err(e)?;
        }
        Ok(())
    }
    fn overlap_deadline(&self) -> Option<Instant> {
        self.running.as_ref()?.engine.next_hello()
    }
    fn overlap(&mut self, now: Instant) {
        if let Some(r) = &mut self.running {
            r.engine.hellos(now);
        }
        self.act();
    }
    fn resume(&mut self, _now: Instant) {
        if let Some(r) = &mut self.running {
            r.engine.late = true;
        }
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
                    let conf = self.conf.instance.as_ref().ok_or("it is not configured")?;
                    i.engine.debug = self.debug.clone();
                    i.engine.adopt(conf, &self.filters, &self.ifaces, &self.conf.ifs, &i.joined);
                    i.sock = r.fds.pop().map(|f| Sock::from_fd(f, true, 0));
                    if i.sock.is_none() {
                        self.retry.set((), now + RETRY);
                    }
                    self.running = Some(i);
                }
                _ => r.unknown().map_err(e)?,
            }
        }
        Ok(())
    }
    fn go(&mut self, now: Instant) {
        self.works = true;
        if let Some(r) = &mut self.running {
            r.engine.go(now);
        }
        if self.running.is_none() || self.rib.sync(0).is_err() {
            self.catch_up(now);
        }
    }

    fn stop(&mut self, why: Stop, _now: Instant) {
        if why == Stop::Restart {
            return;
        }
        if let Some(r) = &mut self.running {
            r.engine.stop();
        }
        self.act();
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
        assert_eq!(ok("show babel interface"), Exec::Interfaces(None));
        assert_eq!(ok("show babel interface eth0"), Exec::Interfaces(Some("eth0")));
        assert_eq!(ok("show babel neighbor"), Exec::Neighbors(None));
        assert_eq!(ok("show babel neighbor eth0"), Exec::Neighbors(Some("eth0")));
        assert_eq!(ok("show babel route"), Exec::Routes(Which::All));
        assert_eq!(ok("show babel route 10.0.0.1"), Exec::Routes(Which::Address("10.0.0.1".parse().unwrap())));
        assert_eq!(ok("show babel route 2001:db8::/32"), Exec::Routes(Which::Exactly("2001:db8::/32".parse().unwrap())));
        assert_eq!(ok("show babel parameters"), Exec::Parameters);
        assert_eq!(ok("show debugging babel"), Exec::Debugging);
        for l in ["show babel", "show babel route x", "show babel interface a b", "clear babel route"] {
            assert!(parse(l).is_err(), "{l}");
        }
    }
}
