//! Owns the connections and connects everything to the rest of the router.

use crate::config::{Config, PolicyKey};
use crate::pcep::{self, Engine, Server};
use crate::policy::{self, Policies};
use crate::handover::{read, write};
use crate::{show, ted};
use module_api::handover::{In, Out as ToNext};
use module_api::{debug, warn, CmdError, Command, ConfigLine, Context, Section, Services, Stop, Subscription};
use proto_rt::ifaces::{ipv6_of, is_link_local};
use proto_rt::{putln, Handle, Ifaces, Rng, Sock, Watch};
use rib_api::{LabelAction, Labels, NextHop, NextHopGroup, Proto, RibClient, RibEvent, VrfId};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use ted_api::{Protocol, View};

/// What can be logged, and the command for it.
const KINDS: [(&str, &str); 6] = [
    ("policy", "policy"),
    ("mpls-te", "mpls-te"),
    ("basic", "pcep basic"),
    ("path", "pcep path"),
    ("message", "pcep message"),
    ("pceplib", "pcep pceplib"),
];

pub(crate) struct Conn {
    pub sock: Sock,
    pub token: u64,
    pub connecting: bool,
    /// Not sent yet.
    pub out: Vec<u8>,
}

pub struct Manager {
    conf: Config,
    debug: Arc<BTreeSet<&'static str>>,
    policies: Policies,
    engine: Engine,
    conns: BTreeMap<String, Conn>,
    tokens: u64,
    ifaces: Ifaces,
    /// Binding SIDs that do not work, and why.
    refused: BTreeMap<u32, String>,
    rib: Arc<dyn RibClient>,
    /// The candidate paths have to be looked at again.
    changed: bool,
    dirty: Option<Instant>,
    services: Services,
    me: Handle<Input>,
    ted: Option<Ted>,
    /// When to look segments up again.
    look: Option<Instant>,
    /// Another process goes on, or has done so until just now. Then the RIB may not have told
    /// all that it knew. What it has said about policies meanwhile.
    waits: Option<BTreeMap<PolicyKey, bool>>,
    /// What that process knew of the database.
    before: View,
}

/// From the database of links and nodes, with the number of the watch.
pub struct Input(u64, Protocol, ted_api::Event);

/// The database that `mpls-te import` names.
struct Ted {
    from: Protocol,
    id: u64,
    view: View,
    _watch: Vec<Subscription>,
}

/// Changes come in groups.
const GATHER: Duration = Duration::from_millis(100);
/// For [`RibClient::sync`].
const SYNC: u64 = 1 << 32;

const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
    Command::config(s, syntax, help)
}
const fn x(syntax: &'static str, help: &'static str) -> Command {
    Command::exec(syntax, help)
}

const COMMANDS: &[Command] = {
    use Section::{CandidatePath, Pcc, Pce, PceConfig, SegmentList, SrPolicy, Top, TrafficEng};
    const TIMER: &str = "timer [keep-alive (1-63)] [min-peer-keep-alive (1-255)] [max-peer-keep-alive (1-255)] [dead-timer (4-255)] [min-peer-dead-timer (4-255)] [max-peer-dead-timer (4-255)] [pcep-request (1-120)] [session-timeout-interval (1-120)] [delegation-timeout (1-60)]";
    const SOURCE: &str = "source-address [<ip A.B.C.D|ipv6 X:X::X:X>] [port (1024-65535)]";
    &[
        c(Top, "debug pathd <policy|mpls-te>", "Log what is done about policies"),
        c(Top, "debug pathd pcep [basic] [path] [message] [pceplib]", "Log what is done about servers"),
        c(TrafficEng, "mpls-te on", "Keep a database of links and nodes"),
        c(TrafficEng, "mpls-te import <ospfv2|ospfv3|isis>", "Where the database is from"),
        c(SegmentList, "index (0-4294967295) mpls label (16-1048575)", "Segment by its label"),
        c(SegmentList, "index (0-4294967295) nai prefix <A.B.C.D/M|X:X::X:X/M> <algorithm (0-1)|iface (0-4294967295)>", "Segment of a node or interface"),
        c(SegmentList, "index (0-4294967295) nai adjacency <A.B.C.D|X:X::X:X> <A.B.C.D|X:X::X:X>", "Segment of an adjacency"),
        c(SrPolicy, "name NAME", "Name of the policy"),
        c(SrPolicy, "binding-sid (16-1048575)", "Label that stands for the policy"),
        c(SrPolicy, "candidate-path preference (0-4294967295) name NAME explicit segment-list NAME", "Configured path"),
        c(CandidatePath, "bandwidth BANDWIDTH [required]", "Bytes per second"),
        c(CandidatePath, "affinity <exclude-any|include-any|include-all> BITS", "Which links may be used, such as 0x000000ff"),
        c(CandidatePath, "metric [bound] <igp|te|hc|abc|lmll|cigp|cte|pigp|pte|phc|msd|pd|pdv|pl|ppd|ppdv|ppl|nap|nlp|dc|bnc> VALUE [required] [computed]", "Limit of a metric"),
        c(CandidatePath, "objective-function <mcp|mlp|mbp|mbc|mll|mcc|spt|mct|mplp|mup|mrup|mtd|mbn|mctd|msl|mss|msn> [required]", "What makes a path the best one"),
        c(PceConfig, SOURCE, "Local address"),
        c(PceConfig, TIMER, "Seconds"),
        c(PceConfig, "tcp-md5-auth KEY", "Password of the session"),
        c(PceConfig, "sr-draft07", "Talk about segments as before RFC 8408"),
        c(PceConfig, "pce-initiated", "The server may create paths"),
        c(Pce, "address <ip A.B.C.D|ipv6 X:X::X:X> [port (1024-65535)]", "Address of the server"),
        c(Pce, "config NAME", "Use shared settings"),
        c(Pce, SOURCE, "Local address"),
        c(Pce, TIMER, "Seconds"),
        c(Pce, "tcp-md5-auth KEY", "Password of the session"),
        c(Pce, "sr-draft07", "Talk about segments as before RFC 8408"),
        c(Pce, "pce-initiated", "The server may create paths"),
        c(Pcc, "msd (1-32)", "The most labels that this router can push"),
        c(Pcc, "peer NAME [precedence (1-255)]", "Connect to a server"),
        x("show sr-te policy [detail]", "Policies"),
        x("show sr-te pcep counters", "Messages of all sessions"),
        x("show sr-te pcep pce-config [NAME]", "Shared settings"),
        x("show sr-te pcep pce [NAME]", "Servers"),
        x("show sr-te pcep pcc", "Settings of the client"),
        x("show sr-te pcep session [NAME] [json]", "Sessions"),
        x("show pathd ted database <verbose|json>", "Database of links and nodes"),
        x("clear sr-te pcep session [NAME]", "Start sessions again"),
        x("show debugging pathd", "What is being logged"),
    ]
};

#[derive(Debug, PartialEq)]
enum Exec<'a> {
    Debugging,
    Policies(bool),
    Counters,
    Groups(Option<&'a str>),
    Servers(Option<&'a str>),
    Client,
    Sessions(Option<&'a str>, bool),
    Clear(Option<&'a str>),
    /// As JSON?
    Database(bool),
}

fn parse(line: &str) -> Result<Exec<'_>, CmdError> {
    let w: Vec<&str> = line.split(' ').collect();
    let (w, json) = match w[..] {
        ["show", "sr-te", "pcep", "session", .., "json"] => (&w[..w.len() - 1], true),
        _ => (&w[..], false),
    };
    let name = w.get(4).copied();
    Ok(match w {
        ["show", "debugging"] | ["show", "debugging", "pathd"] => Exec::Debugging,
        ["show", "sr-te", "policy"] => Exec::Policies(false),
        ["show", "sr-te", "policy", "detail"] => Exec::Policies(true),
        ["show", "sr-te", "pcep", "counters"] => Exec::Counters,
        ["show", "sr-te", "pcep", "pcc"] => Exec::Client,
        ["show", "sr-te", "pcep", what, ..] if w.len() <= 5 => match *what {
            "pce-config" => Exec::Groups(name),
            "pce" => Exec::Servers(name),
            "session" => Exec::Sessions(name, json),
            _ => return Err(CmdError::Unknown),
        },
        ["show", "pathd", "ted", "database", how @ ("verbose" | "json")] => Exec::Database(*how == "json"),
        ["clear", "sr-te", "pcep", "session", ..] if w.len() <= 5 => Exec::Clear(name),
        _ => return Err(CmdError::Unknown),
    })
}

/// Segments as a next hop: wherever packets with the first label go.
fn hops(l: Labels) -> NextHopGroup {
    NextHopGroup::new(vec![NextHop::labels(l)], false)
}

impl Manager {
    fn servers(&self) -> BTreeMap<String, Server> {
        let p = &self.conf.pcep;
        let one = |(name, precedence): (&String, &u8)| {
            let s = p.servers.get(name)?;
            Some((name.clone(), Server { address: s.address?, port: s.port, precedence: *precedence, msd: p.msd(), options: p.options(s) }))
        };
        p.peers.iter().filter_map(one).collect()
    }

    /// Bring everything in line with the configuration and the addresses.
    fn refresh(&mut self, now: Instant) {
        self.dirty = None;
        let v4 = self.ifaces.vrfs.get(&VrfId::DEFAULT).and_then(|v| v.router_id).map(IpAddr::V4);
        let of = |lo: bool| {
            let ifs = self.ifaces.ifs.values().filter(move |i| i.vrf == VrfId::DEFAULT && (i.name == "lo") == lo);
            ifs.flat_map(ipv6_of).map(|a| a.0).filter(|a| !a.is_loopback() && !is_link_local(*a)).max()
        };
        let v6 = of(true).or(of(false)).map(IpAddr::V6);
        self.engine.router(v4, v6, now);
        self.engine.debug = self.debug.clone();
        self.engine.configure(self.servers(), now);
        self.import();
        self.changed = true;
        self.act(now);
    }

    /// Watch the database that is configured now.
    fn import(&mut self) {
        let from = self.conf.import.filter(|_| self.conf.database);
        let from = from.and_then(|n| Protocol::ALL.into_iter().find(|p| p.name() == n));
        if self.ted.as_ref().map(|t| t.from) == from {
            return;
        }
        self.ted = None;
        self.look = None;
        let view = std::mem::take(&mut self.before);
        self.policies.known = ted::merge(&view);
        self.ted = from.map(|from| {
            self.tokens += 1;
            let (id, me) = (self.tokens, self.me.clone());
            let watch = ted_api::watch_on(&self.services, &[from], &view, move |p, e| {
                me.send(Input(id, p, e));
            });
            Ted { from, id, view, _watch: watch }
        });
    }

    /// The RIB has told at least as much as the process before this one knew.
    fn informed(&mut self, now: Instant) {
        let Some(heard) = self.waits.take() else { return };
        heard.into_iter().for_each(|(k, up)| self.policies.usable(k, up));
        self.refresh(now);
    }

    fn connect(&mut self, name: &str) -> io::Result<()> {
        let s = &self.engine.peers[name].server;
        let v6 = s.address.is_ipv6();
        let source = s.options.source.filter(|a| a.is_ipv6() == v6);
        let port = s.options.source_port.unwrap_or(0);
        let mut sock = Sock::tcp(v6)?.reuse()?.control_traffic()?;
        match (source, port) {
            (Some(a), p) => sock = sock.bind(SocketAddr::new(a, p))?,
            (None, 0) => {}
            (None, p) => sock = sock.port(p)?,
        }
        if let Some(k) = &s.options.md5 {
            sock.tcp_md5(s.address, k)?;
        }
        sock.no_delay()?;
        sock.connect(SocketAddr::new(s.address, s.port))?;
        self.tokens += 1;
        self.conns.insert(name.into(), Conn { sock, token: self.tokens, connecting: true, out: vec![] });
        Ok(())
    }

    /// Do what the engine and the policies ask for, until there is nothing left.
    fn act(&mut self, now: Instant) {
        loop {
            let out = std::mem::take(&mut self.engine.out);
            if out.is_empty() && !self.changed {
                return;
            }
            for o in out {
                match o {
                    pcep::Out::Connect(name) => {
                        if let Err(e) = self.connect(&name) {
                            debug!("pcep: connecting to {name}: {e}");
                            self.engine.closed(&name, now);
                        }
                    }
                    pcep::Out::Disconnect(name) => drop(self.conns.remove(&name)),
                    pcep::Out::Send(name, data) => {
                        let Some(c) = self.conns.get_mut(&name) else { continue };
                        c.out.extend(data);
                        if c.flush().is_err() {
                            self.engine.closed(&name, now);
                        }
                    }
                    pcep::Out::Give(key, hops, server) => {
                        self.policies.give(key, hops, &server);
                        self.changed = true;
                    }
                    pcep::Out::Create(key, path) => {
                        self.policies.create(key, path);
                        self.changed = true;
                    }
                    pcep::Out::Remove(key) => {
                        self.policies.remove(&key);
                        self.changed = true;
                    }
                    pcep::Out::Forget => {
                        self.policies.forget();
                        self.changed = true;
                    }
                }
            }
            if std::mem::take(&mut self.changed) {
                self.policies.refresh(&self.conf);
                self.tell_rib();
                self.engine.update(self.policies.paths(), now);
            }
        }
    }

    fn tell_rib(&mut self) {
        for o in std::mem::take(&mut self.policies.out) {
            if self.debug.contains("policy") {
                debug!("sr-te: {o:?}");
            }
            // If the RIB is gone, so is this process soon.
            let _ = match o {
                policy::Out::Policy(k, l) => self.rib.set_policy(k.color, k.endpoint, l.map(hops)),
                policy::Out::Label(b, l) => self.rib.set_label(b, l.map(|l| LabelAction::Forward(hops(l)))),
                policy::Out::Reserve(b) => self.rib.reserve_labels(b, 1),
                policy::Out::Release(b) => self.rib.release_labels(b, 1),
            };
        }
    }

    fn debugged(&self) -> impl Iterator<Item = &'static str> + '_ {
        KINDS.into_iter().filter(|k| self.debug.contains(k.0)).map(|k| k.1)
    }

    fn configure_debug(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let kinds: Vec<&str> = match w {
            ["pcep"] => KINDS[2..].iter().map(|k| k.0).collect(),
            ["pcep", kinds @ ..] => kinds.to_vec(),
            [kind @ ("policy" | "mpls-te")] => vec![kind],
            _ => return Err(CmdError::Unknown),
        };
        let all = if w[0] == "pcep" { &KINDS[2..] } else { &KINDS[..2] };
        let found: Option<Vec<&'static str>> = kinds.iter().map(|k| all.iter().find(|a| a.0 == *k).map(|a| a.0)).collect();
        let d = Arc::make_mut(&mut self.debug);
        for k in found.ok_or(CmdError::Unknown)? {
            if no {
                d.remove(k);
            } else {
                d.insert(k);
            }
        }
        Ok(())
    }
}

impl Conn {
    fn flush(&mut self) -> io::Result<()> {
        while !self.connecting && !self.out.is_empty() {
            match self.sock.write(&self.out)? {
                0 => break,
                n => drop(self.out.drain(..n)),
            }
        }
        Ok(())
    }
}

impl proto_rt::Protocol for Manager {
    type Input = Input;
    const NAME: &'static str = "srte";
    const COMMANDS: &'static [Command] = COMMANDS;

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || (l.path.is_empty() && l.words().1.starts_with(&["debug", "pathd"]))
    }
    fn runs(l: &ConfigLine) -> bool {
        Config::wants(l)
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        let c = Config::default();
        let e = Engine::new(Rng::new(0));
        Ok(match parse(line)? {
            Exec::Debugging => return Err(CmdError::Unknown),
            Exec::Policies(detail) => Policies::default().show(detail),
            Exec::Counters => e.show_counters(),
            Exec::Groups(n) => show::groups(&c, n)?,
            Exec::Servers(n) => show::servers(&c, n)?,
            Exec::Client => format!("pcc msd {}\n", c.pcep.msd()),
            Exec::Sessions(n, json) => e.show_sessions(&c, n, json)?,
            Exec::Clear(Some(n)) => return Err(format!("PCE [{n}] does not exist.").into()),
            Exec::Database(_) => ted::DISABLED.into(),
            Exec::Clear(None) => "Cleared [0] PCEP sessions\n".into(),
        })
    }

    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Self> {
        let rib = ctx.connect_rib(Proto::SrTe, me.rib_sink()).map_err(io::Error::other)?;
        rib.subscribe(rib_api::Subscription { interfaces: true, vrfs: true, ..Default::default() }).map_err(io::Error::other)?;
        Ok(Manager {
            conf: Config::default(),
            debug: Arc::default(),
            policies: Policies::default(),
            engine: Engine::new(Rng::from_system()),
            conns: BTreeMap::new(),
            tokens: 0,
            ifaces: Ifaces::default(),
            refused: BTreeMap::new(),
            rib,
            changed: false,
            dirty: None,
            services: ctx.services().clone(),
            me,
            ted: None,
            look: None,
            waits: ctx.takes_over().then(BTreeMap::new),
            before: View::default(),
        })
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        match ev {
            RibEvent::Synced(SYNC) => self.informed(now),
            RibEvent::Policy { color, endpoint, up } => {
                if let Some(heard) = &mut self.waits {
                    heard.insert(PolicyKey { endpoint, color }, up);
                    return;
                }
                self.policies.usable(PolicyKey { endpoint, color }, up);
                self.changed = true;
                self.act(now);
            }
            RibEvent::Labels { start, size } => {
                if size == 0 {
                    warn!("sr-te: the binding SID {start} is not available");
                }
                self.policies.reserved(start, size > 0);
                self.changed = true;
                self.act(now);
            }
            RibEvent::LabelFailed { label, error } => {
                if self.refused.get(&label) != Some(&error) {
                    warn!("sr-te: binding SID {label}: {error}");
                    self.refused.insert(label, error);
                }
            }
            ev => {
                self.ifaces.update(&ev);
                self.dirty = self.dirty.or(Some(now));
            }
        }
    }

    fn input(&mut self, Input(id, from, e): Input, now: Instant) {
        let Some(t) = self.ted.as_mut().filter(|t| t.id == id) else { return };
        if self.debug.contains("mpls-te") {
            match &e {
                ted_api::Event::Update { origin, changes } => debug!("sr-te: {} changes from {} {}, area {}", changes.len(), from.name(), origin.instance, origin.area),
                e => debug!("sr-te: {}: {e:?}", from.name()),
            }
        }
        t.view.handle(from, e);
        self.look = self.look.or(Some(now + GATHER));
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        out.extend(self.conns.values().map(|c| Watch { fd: c.sock.fd(), token: c.token, write: c.connecting || !c.out.is_empty() }));
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let Some((name, c)) = self.conns.iter_mut().find(|c| c.1.token == token) else { return };
        let name = name.clone();
        let mut data = vec![];
        let connected = std::mem::take(&mut c.connecting);
        let mut gone = if connected { c.sock.take_error().err() } else { None };
        let local = c.sock.local_addr().ok();
        if gone.is_none() {
            gone = c.flush().err();
        }
        let mut buf = [0; 16384];
        while gone.is_none() && data.len() < 1 << 20 {
            match c.sock.read(&mut buf) {
                Ok(Some(0)) => gone = Some(io::ErrorKind::UnexpectedEof.into()),
                Ok(Some(n)) => data.extend_from_slice(&buf[..n]),
                Ok(None) => break,
                Err(e) => gone = Some(e),
            }
        }
        if connected && (gone.is_none() || !data.is_empty()) {
            self.engine.connected(&name, local, now);
        }
        if !data.is_empty() {
            self.engine.received(&name, &data, now);
        }
        if let Some(e) = gone {
            if self.debug.contains("basic") {
                debug!("pcep: {name}: {e}");
            }
            self.engine.closed(&name, now);
        }
        self.act(now);
    }

    fn deadline(&self) -> Option<Instant> {
        self.dirty.filter(|_| self.waits.is_none()).into_iter().chain(self.look).chain(self.engine.deadline()).min()
    }

    fn tick(&mut self, now: Instant) {
        if self.dirty.is_some() && self.waits.is_none() {
            self.refresh(now);
        }
        if self.look.is_some_and(|t| t <= now) {
            self.look = None;
            self.policies.known = self.ted.as_ref().map_or(vec![], |t| ted::merge(&t.view));
            self.changed = true;
        }
        self.engine.tick(now);
        self.act(now);
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        let (no, w) = l.words();
        match w[..] {
            ["debug", "pathd", ref rest @ ..] if l.path.is_empty() => self.configure_debug(no, rest),
            _ => self.conf.configure(l),
        }
    }

    fn apply(&mut self, now: Instant) {
        if self.waits.is_none() {
            self.refresh(now);
        }
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        self.debugged().for_each(|k| putln!(o, "debug pathd {k}"));
        o + &self.conf.write()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        Ok(match parse(line)? {
            Exec::Debugging => {
                let mut o = String::from("Path debugging status:\n");
                self.debugged().for_each(|k| putln!(o, "  Pathd {k} debugging is on"));
                o
            }
            Exec::Policies(detail) => self.policies.show(detail),
            Exec::Counters => self.engine.show_counters(),
            Exec::Groups(n) => show::groups(&self.conf, n)?,
            Exec::Servers(n) => show::servers(&self.conf, n)?,
            Exec::Client => format!("pcc msd {}\n", self.conf.pcep.msd()),
            Exec::Sessions(n, json) => self.engine.show_sessions(&self.conf, n, json)?,
            Exec::Database(_) if !self.conf.database => ted::DISABLED.into(),
            Exec::Database(json) => {
                let nothing = View::default();
                let view = self.ted.as_ref().map_or(&nothing, |t| &t.view);
                if json { ted::json(view) } else { ted::show(view) }
            }
            Exec::Clear(which) => {
                if let Some(n) = which.filter(|n| !self.engine.peers.contains_key(*n)) {
                    return Err(self.engine.show_sessions(&self.conf, Some(n), false).unwrap_err().into());
                }
                let names: Vec<String> = self.engine.peers.keys().filter(|n| which.is_none_or(|w| w == *n)).cloned().collect();
                let mut o = String::new();
                for n in &names {
                    self.engine.reset(n, now);
                    putln!(o, "PCEP session cleared for peer {n}");
                }
                self.act(now);
                if which.is_none() {
                    putln!(o, "Cleared [{}] PCEP sessions", names.len());
                }
                o
            }
        })
    }

    const HANDOVER: u32 = 1;
    /// Dead timers have at least four seconds.
    const HANDOVER_LIMIT: Duration = Duration::from_secs(2);

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }
    fn export(&mut self, to: &mut ToNext, now: Instant) -> Result<(), String> {
        self.engine.will_pause(Self::HANDOVER_LIMIT + Duration::from_secs(1), now);
        self.act(now);
        let nothing = View::default();
        let view = self.ted.as_ref().map_or(&nothing, |t| &t.view);
        write(to, &self.engine, &self.policies, &self.conns, view).map_err(|e| e.to_string())
    }
    fn adopt(&mut self, from: &mut In, _now: Instant) -> Result<(), String> {
        self.before = read(from, &self.conf, self.servers(), &mut self.engine, &mut self.policies, &mut self.conns).map_err(|e| e.to_string())?;
        for c in self.conns.values_mut() {
            self.tokens += 1;
            c.token = self.tokens;
        }
        Ok(())
    }
    fn go(&mut self, now: Instant) {
        // The answers have gone to the old process.
        for b in self.policies.unanswered() {
            let _ = self.rib.reserve_labels(b, 1);
        }
        if self.rib.sync(SYNC).is_err() {
            self.informed(now);
        }
    }

    fn stop(&mut self, _why: Stop, now: Instant) {
        self.engine.stop(now);
        self.act(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        let ok = |l| parse(l).unwrap();
        assert_eq!(ok("show sr-te policy"), Exec::Policies(false));
        assert_eq!(ok("show sr-te policy detail"), Exec::Policies(true));
        assert_eq!(ok("show sr-te pcep counters"), Exec::Counters);
        assert_eq!(ok("show sr-te pcep pcc"), Exec::Client);
        assert_eq!(ok("show sr-te pcep pce-config"), Exec::Groups(None));
        assert_eq!(ok("show sr-te pcep pce-config G"), Exec::Groups(Some("G")));
        assert_eq!(ok("show sr-te pcep pce P"), Exec::Servers(Some("P")));
        assert_eq!(ok("show sr-te pcep session"), Exec::Sessions(None, false));
        assert_eq!(ok("show sr-te pcep session json"), Exec::Sessions(None, true));
        assert_eq!(ok("show sr-te pcep session P json"), Exec::Sessions(Some("P"), true));
        assert_eq!(ok("clear sr-te pcep session"), Exec::Clear(None));
        assert_eq!(ok("clear sr-te pcep session P"), Exec::Clear(Some("P")));
        assert_eq!(ok("show pathd ted database verbose"), Exec::Database(false));
        assert_eq!(ok("show pathd ted database json"), Exec::Database(true));
        assert_eq!(ok("show debugging pathd"), Exec::Debugging);
        for l in ["show sr-te", "show sr-te pcep", "show sr-te pcep pce a b", "show sr-te policy x", "clear sr-te pcep session a b"] {
            assert!(parse(l).is_err(), "{l}");
        }
    }
}
