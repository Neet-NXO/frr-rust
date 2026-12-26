//! Owns the sockets and connects the engine to the rest of the router.

use crate::config::Config;
use crate::engine::{Engine, Out};
use crate::handover::{read, write};
use crate::packet::{GROUP4, GROUP6, PROTO, TTL};
use module_api::handover::{In, Out as ToNext};
use module_api::{debug, warn, CmdError, Command, ConfigLine, Context, Section, Stop};
use proto_rt::cli::{num, show, strip};
use proto_rt::sock::strip_ipv4;
use proto_rt::{putln, Handle, Ifaces, Protocol, SendOpt, Sock, Watch};
use rib_api::{Proto, RibClient, RibEvent};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

const BURST: usize = 256;
/// Not one of those that the event loop uses.
const SYNC: u64 = 1 << 32;
const DEBUGS: [&str; 7] = ["protocol", "autoconfigure", "packets", "sockets", "ndisc", "arp", "zebra"];

pub struct Manager {
    conf: Config,
    engine: Engine,
    ifaces: Ifaces,
    rib: Arc<dyn RibClient>,
    /// IPv4 and IPv6; opened when needed.
    socks: [Option<Sock>; 2],
    /// Another process works still, whose place this one will take, or may have known more of
    /// the interfaces than this one does so far.
    waits: bool,
    debug: BTreeSet<String>,
    dirty: Option<Instant>,
}

const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
    Command::config(s, syntax, help)
}

const COMMANDS: &[Command] = {
    use Section::{Interface, Top};
    &[
        c(Top, "vrrp autoconfigure [version (2-3)]", "Make virtual routers for interfaces with virtual MAC addresses"),
        c(Top, "vrrp default <advertisement-interval (10-40950)|preempt|priority (1-254)|checksum-with-ipv4-pseudoheader|shutdown>", "Settings of new virtual routers"),
        c(Top, "debug vrrp [{protocol|autoconfigure|packets|sockets|ndisc|arp|zebra}]", "Log VRRP activity"),
        c(Interface, "vrrp (1-255) [version (2-3)]", "Take part in a virtual router"),
        c(Interface, "vrrp (1-255) advertisement-interval (10-40950)", "Milliseconds, in steps of 10"),
        c(Interface, "vrrp (1-255) ip A.B.C.D", "Shared IPv4 address"),
        c(Interface, "vrrp (1-255) ipv6 X:X::X:X", "Shared IPv6 address"),
        c(Interface, "vrrp (1-255) preempt", "Take over from routers with a lower priority"),
        c(Interface, "vrrp (1-255) checksum-with-ipv4-pseudoheader", "How to compute checksums in version 3"),
        c(Interface, "vrrp (1-255) priority (1-255)", "The highest becomes the master; 255 for the router that has the addresses"),
        c(Interface, "vrrp (1-255) shutdown", "Do not take part"),
        Command::exec("show vrrp [interface INTERFACE] [(1-255)] [json]", "State of the virtual routers"),
        Command::exec("show vrrp [interface INTERFACE] [(1-255)] summary", "One line for each virtual router"),
        Command::exec("show debugging vrrp", "What is being logged"),
    ]
};

/// Interface and number that a command is about.
fn chosen<'a>(w: &[&'a str]) -> Result<(Option<&'a str>, Option<u8>), CmdError> {
    let (i, w) = match w {
        ["interface", i, w @ ..] => (Some(*i), w),
        w => (None, w),
    };
    match w {
        [] => Ok((i, None)),
        [v] => Ok((i, Some(num(v, 1, 255)?))),
        _ => Err(CmdError::Unknown),
    }
}

impl Manager {
    fn sock(&mut self, v6: bool) -> Option<&Sock> {
        let s = &mut self.socks[v6 as usize];
        if s.is_none() {
            match Sock::raw(v6, PROTO).and_then(|s| s.ttl(TTL)?.multicast_loop(false)?.control_traffic()) {
                Ok(new) => *s = Some(new),
                Err(e) => warn!("socket: {e}"),
            }
        }
        s.as_ref()
    }

    fn act(&mut self, now: Instant) {
        for o in std::mem::take(&mut self.engine.out) {
            match o {
                Out::Join { ifindex, v6, on } => {
                    let group = if v6 { GROUP6.into() } else { IpAddr::V4(GROUP4) };
                    if self.debug.contains("sockets") {
                        debug!("{} {group} on {}", if on { "joining" } else { "leaving" }, self.ifaces.name(ifindex));
                    }
                    let name = self.ifaces.name(ifindex);
                    let vrf = self.ifaces.get(ifindex).map_or(0, |i| i.vrf.0);
                    let Some(s) = self.sock(v6) else { continue };
                    if !on {
                        // It fails if the interface is gone.
                        let _ = s.leave(group, ifindex);
                    } else if let Err(e) = s.join_in(group, ifindex, vrf) {
                        warn!("joining the group on {name}: {e}");
                    }
                }
                Out::Advert { key, ifindex, src, data } => {
                    let v6 = src.is_ipv6();
                    let to = SocketAddr::new(if v6 { GROUP6.into() } else { GROUP4.into() }, 0);
                    let Some(s) = self.sock(v6) else { continue };
                    if let Err(e) = s.send(&data, to, SendOpt { src: Some(src), ifindex, ttl: None }) {
                        debug!("{} {}: sending from {src}: {e}", key.0, key.1);
                        self.engine.failed(&key, false, now);
                    }
                }
                Out::Frame { key, ifindex, data } => {
                    let kind = u16::from_be_bytes([data[12], data[13]]);
                    if let Err(e) = Sock::packet(kind, ifindex).and_then(|s| s.write(&data)) {
                        debug!("{} {}: announcing: {e}", key.0, key.1);
                        self.engine.failed(&key, true, now);
                    }
                }
                Out::Protodown { ifindex, on } => {
                    if self.debug.contains("zebra") {
                        debug!("{}: protodown {}", self.ifaces.name(ifindex), if on { "on" } else { "off" });
                    }
                    let _ = self.rib.set_protodown(ifindex, on);
                }
                Out::RouterAdverts { ifindex, on } => {
                    let _ = self.rib.set_advertise(ifindex, on);
                }
            }
        }
    }
}

impl Protocol for Manager {
    type Input = ();
    const NAME: &'static str = "vrrp";
    const COMMANDS: &'static [Command] = COMMANDS;

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || l.line.starts_with("debug vrrp") || l.line.starts_with("no vrrp default ")
    }
    fn runs(l: &ConfigLine) -> bool {
        // Not the defaults for others.
        matches!((l.section(), &l.words().1[..]), (Section::Interface, ["vrrp", ..]) | (Section::Top, ["vrrp", "autoconfigure", ..]))
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        let w: Vec<&str> = line.split(' ').collect();
        let ["show", "vrrp", ref w @ ..] = w[..] else { return Err(CmdError::Unknown) };
        let (w, json) = strip(w, "json");
        let (w, summary) = strip(w, "summary");
        chosen(w)?;
        let e = Engine::default();
        Ok(if json { "[]\n".into() } else if summary { e.show_summary(None, None) } else { String::new() })
    }

    fn new(ctx: Context, me: Handle<()>) -> io::Result<Manager> {
        // There are no routes; the name only identifies the connection.
        let rib = ctx.connect_rib(Proto::Vrrp, me.rib_sink()).map_err(io::Error::other)?;
        let s = rib_api::Subscription { interfaces: true, ..Default::default() };
        rib.subscribe(s).map_err(io::Error::other)?;
        Ok(Manager {
            conf: Config::default(),
            engine: Engine::default(),
            ifaces: Ifaces::default(),
            rib,
            socks: [None, None],
            waits: ctx.takes_over(),
            debug: BTreeSet::new(),
            dirty: None,
        })
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        if let RibEvent::Synced(SYNC) = ev {
            self.waits = false;
            return self.apply(now);
        }
        self.ifaces.update(&ev);
        self.dirty = self.dirty.or(Some(now));
    }

    fn input(&mut self, _: (), _: Instant) {}

    fn watches(&self, out: &mut Vec<Watch>) {
        let w = |(i, s): (usize, &Option<Sock>)| s.as_ref().map(|s| Watch { fd: s.fd(), token: i as u64, write: false });
        out.extend(self.socks.iter().enumerate().filter_map(w));
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let v6 = token == 1;
        let mut buf = [0; 5000];
        for _ in 0..BURST {
            let Some(s) = &self.socks[token as usize] else { break };
            let m = match s.recv(&mut buf) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    debug!("receiving: {e}");
                    break;
                }
            };
            let mut p = &buf[..m.len];
            if !v6 {
                let Some((_, rest)) = strip_ipv4(p) else { continue };
                p = rest;
            }
            if m.dst.is_some_and(|d| d.is_multicast()) {
                self.engine.receive(v6, m.src.ip(), m.ifindex, m.ttl, p, now);
            }
        }
        self.act(now);
    }

    fn deadline(&self) -> Option<Instant> {
        self.engine.deadline().into_iter().chain(self.dirty.filter(|_| !self.waits)).min()
    }

    fn tick(&mut self, now: Instant) {
        if !self.waits && self.dirty.take().is_some() {
            self.engine.refresh(&self.conf, &self.ifaces, now);
        }
        self.engine.tick(now);
        self.act(now);
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let ["debug", "vrrp", ref w @ ..] = w[..] else { return self.conf.configure(l) };
        let w = if w.is_empty() { &DEBUGS[..] } else { w };
        if w.iter().any(|x| !DEBUGS.contains(x)) {
            return Err(CmdError::Unknown);
        }
        for x in w {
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
        self.engine.debug = Arc::new(self.debug.clone());
        self.engine.refresh(&self.conf, &self.ifaces, now);
        self.act(now);
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        if self.debug.len() == DEBUGS.len() {
            o += "debug vrrp\n";
        } else {
            self.debug.iter().for_each(|d| putln!(o, "debug vrrp {d}"));
        }
        o + &self.conf.config()
    }

    fn command(&mut self, line: &str, _now: Instant) -> Result<String, CmdError> {
        let w: Vec<&str> = line.split(' ').collect();
        match w[..] {
            ["show", "debugging"] | ["show", "debugging", "vrrp"] => {
                let mut o = String::from("VRRP debugging status:\n");
                self.debug.iter().for_each(|d| putln!(o, "  VRRP {d} debugging is on"));
                Ok(o)
            }
            ["show", "vrrp", ref w @ ..] => {
                let (w, json) = strip(w, "json");
                let (w, summary) = strip(w, "summary");
                let (i, v) = chosen(w)?;
                if summary {
                    return Ok(self.engine.show_summary(i, v));
                }
                show(json, || self.engine.show_json(i, v), || self.engine.show(i, v))
            }
            _ => Err(CmdError::Unknown),
        }
    }

    fn stop(&mut self, why: Stop, now: Instant) {
        // After a restart we would have to wait anyway, so the others may as well
        // take over at once.
        let _ = why;
        self.engine.stop(now);
        self.act(now);
    }

    const HANDOVER: u32 = 1;

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }

    fn export(&mut self, to: &mut ToNext, _now: Instant) -> Result<(), String> {
        write(to, &self.engine, &self.socks).map_err(|e| e.to_string())
    }

    fn overlap(&mut self, now: Instant) {
        self.engine.overlap(now);
        self.act(now);
    }

    fn overlap_deadline(&self) -> Option<Instant> {
        self.engine.overlap_deadline()
    }

    fn adopt(&mut self, from: &mut In, _now: Instant) -> Result<(), String> {
        read(from, &mut self.engine, &mut self.socks).map_err(|e| e.to_string())?;
        self.engine.see(&self.ifaces);
        Ok(())
    }

    fn go(&mut self, now: Instant) {
        if self.rib.sync(SYNC).is_err() {
            self.waits = false;
            self.apply(now);
        }
    }
}
