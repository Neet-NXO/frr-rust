//! A new process takes the place of this one: see [`module_api::handover`].
//!
//! It gets all that was learned, and the sockets with what waits in them, like the questions
//! of the kernel for neighbors, which are asked only once. The neighbors in the kernel and
//! the routes in the RIB stay. What the RIB says of other routes the new process hears by
//! itself, except for those behind our own.

use crate::config::Config;
use crate::engine::{Binding, Engine, Entry, Iface, Key, Kind, Peer, Registration, Request, Server, Shortcut, Side, To, Vc, T};
use crate::routes::Route;
use module_api::handover::{bytes, maybe_time, In, Out, Record};
use rib_api::Prefix;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::IpAddr;
use std::time::Instant;

// The names of the fields of these, and of those from the engine that say so, are what the
// next version reads and what this one reads of the last. More can be added with
// `#[serde(default)]`. The configuration is not among them, and nothing that follows from
// the rest.

/// Records "vici" and "events", each with the socket if there is a connection.
#[derive(Serialize, Deserialize)]
pub(crate) struct Local {
    #[serde(with = "bytes")]
    pub out: Vec<u8>,
    /// Of a message.
    #[serde(with = "bytes")]
    pub partial: Vec<u8>,
    #[serde(with = "maybe_time")]
    pub retry: Option<Instant>,
}

/// Record "nhrp".
#[derive(Serialize, Deserialize)]
struct Head {
    /// The last number of a request, an event or a server.
    last: u32,
}

/// Record "interface".
#[derive(Serialize, Deserialize)]
struct InterfaceRecord {
    ifindex: u32,
    name: String,
    nbma: Option<IpAddr>,
    nat: Option<IpAddr>,
    enabled: bool,
    linked: Option<u32>,
    /// IPv4 and IPv6.
    sides: [SideRecord; 2],
}

#[derive(Serialize, Deserialize)]
struct SideRecord {
    on: bool,
    addr: Option<IpAddr>,
    mtu: u16,
    servers: Vec<ServerRecord>,
}

#[derive(Serialize, Deserialize)]
struct ServerRecord {
    id: u32,
    proto: Option<IpAddr>,
    name: String,
    hub: bool,
    #[serde(with = "maybe_time")]
    resolve: Option<Instant>,
    registrations: Vec<RegistrationRecord>,
}

#[derive(Serialize, Deserialize)]
struct RegistrationRecord {
    nbma: IpAddr,
    proto: Option<IpAddr>,
    timeout: u64,
    request: Option<u32>,
    #[serde(with = "maybe_time")]
    register: Option<Instant>,
    #[serde(with = "maybe_time")]
    unanswered: Option<Instant>,
}

/// Record "peer".
#[derive(Serialize, Deserialize)]
struct PeerRecord {
    ifindex: u32,
    nbma: IpAddr,
    online: bool,
    requested: bool,
    fallback: bool,
    prio: bool,
    #[serde(with = "maybe_time")]
    up: Option<Instant>,
    #[serde(with = "maybe_time")]
    initiate: Option<Instant>,
    #[serde(with = "maybe_time")]
    no_ipsec: Option<Instant>,
}

/// Record "ipsec".
#[derive(Serialize, Deserialize)]
struct VcRecord {
    local: IpAddr,
    remote: IpAddr,
    vc: Vc,
}

/// Record "entry", of the cache.
#[derive(Serialize, Deserialize)]
struct EntryRecord {
    ifindex: u32,
    addr: IpAddr,
    map: bool,
    used: bool,
    up: bool,
    /// Of several interfaces with this address, it is behind this one.
    host: bool,
    cur: Binding,
    new: Option<Binding>,
    event: Option<u32>,
    #[serde(with = "maybe_time")]
    authorize: Option<Instant>,
}

/// Record "shortcut".
#[derive(Serialize, Deserialize)]
struct ShortcutRecord {
    prefix: Prefix,
    addr: Option<IpAddr>,
    kind: Kind,
    cache: Option<Key>,
    hold: u64,
    wait: u64,
    expiring: bool,
    request: Option<u32>,
    #[serde(with = "maybe_time")]
    expires: Option<Instant>,
    #[serde(with = "maybe_time")]
    purge: Option<Instant>,
    #[serde(with = "maybe_time")]
    retry: Option<Instant>,
    /// The route that it was found with.
    way: Option<(Prefix, Route)>,
}

/// Record "route", one of ours that the RIB has.
#[derive(Serialize, Deserialize)]
struct RouteRecord {
    prefix: Prefix,
    to: To,
    /// The RIB does not tell of one behind it.
    behind: Option<Route>,
}

pub(crate) fn write(to: &mut Out, e: &Engine) -> io::Result<()> {
    let at = |t: T| e.timers.get(&t);
    to.put("nhrp", &Head { last: e.last })?;
    for (&ix, f) in &e.ifs {
        let registration = |id: u32, (a, r): (&IpAddr, &Registration)| RegistrationRecord {
            nbma: *a,
            proto: r.proto,
            timeout: r.timeout,
            request: r.request,
            register: at(T::Register(ix, id, *a)),
            unanswered: at(T::Unanswered(ix, id, *a)),
        };
        let server = |s: &Server| ServerRecord {
            id: s.id,
            proto: s.proto,
            name: s.name.clone(),
            hub: s.hub,
            resolve: at(T::Resolve(ix, s.id)),
            registrations: s.regs.iter().map(|r| registration(s.id, r)).collect(),
        };
        let side = |d: &Side| SideRecord { on: d.on, addr: d.addr, mtu: d.mtu, servers: d.servers.iter().map(server).collect() };
        let r = InterfaceRecord {
            ifindex: ix,
            name: f.name.clone(),
            nbma: f.nbma,
            nat: f.nat,
            enabled: f.enabled,
            linked: e.linked.get(&ix).copied(),
            sides: [side(&f.side[0]), side(&f.side[1])],
        };
        to.put("interface", &r)?;
    }
    for (&p, x) in &e.peers {
        let r = PeerRecord {
            ifindex: p.0,
            nbma: p.1,
            online: x.online,
            requested: x.requested,
            fallback: x.fallback,
            prio: x.prio,
            up: at(T::Up(p)),
            initiate: at(T::Initiate(p)),
            no_ipsec: at(T::NoIpsec(p)),
        };
        to.put("peer", &r)?;
    }
    for (&(local, remote), vc) in &e.vcs {
        to.put("ipsec", &VcRecord { local, remote, vc: vc.clone() })?;
    }
    for (&k, x) in &e.cache {
        let r = EntryRecord {
            ifindex: k.0,
            addr: k.1,
            map: x.map,
            used: x.used,
            up: x.up,
            host: e.hosts.get(&k.1) == Some(&k.0),
            cur: x.cur,
            new: x.new,
            event: x.event,
            authorize: at(T::Authorize(k)),
        };
        to.put("entry", &r)?;
    }
    for (&p, x) in &e.shortcuts {
        let r = ShortcutRecord {
            prefix: p,
            addr: x.addr,
            kind: x.kind,
            cache: x.cache,
            hold: x.hold,
            wait: x.retry,
            expiring: x.expiring,
            request: x.request,
            expires: at(T::Expiring(p)),
            purge: at(T::Purge(p)),
            retry: at(T::Retry(p)),
            way: x.addr.and_then(|a| e.routes.lookup(a)),
        };
        to.put("shortcut", &r)?;
    }
    for (p, w) in &e.installed {
        to.put("route", &RouteRecord { prefix: *p, to: w.clone(), behind: e.routes.get(p) })?;
    }
    Ok(())
}

/// Into an engine that knows nothing yet but what the RIB says. `other` gets the rest.
pub(crate) fn read(from: &mut In, e: &mut Engine, conf: &Config, now: Instant, mut other: impl FnMut(Record) -> io::Result<()>) -> io::Result<()> {
    let mut ways = vec![];
    while let Some(r) = from.next()? {
        match r.kind() {
            "nhrp" => e.last = r.get::<Head>()?.last,
            "interface" => e.adopt_interface(r.get()?, conf, now),
            "peer" => {
                let r: PeerRecord = r.get()?;
                let p = (r.ifindex, r.nbma);
                e.peers.insert(p, Peer { online: r.online, requested: r.requested, fallback: r.fallback, prio: r.prio, ..Peer::default() });
                e.start([(T::Up(p), r.up), (T::Initiate(p), r.initiate), (T::NoIpsec(p), r.no_ipsec)]);
            }
            "ipsec" => {
                let r: VcRecord = r.get()?;
                e.sas.extend(r.vc.sas.iter().map(|c| (*c, (r.local, r.remote))));
                e.vcs.insert((r.local, r.remote), r.vc);
            }
            "entry" => {
                let r: EntryRecord = r.get()?;
                let k = (r.ifindex, r.addr);
                e.start([(T::Expire(k), r.cur.expires), (T::Authorize(k), r.authorize)]);
                e.events.extend(r.event.map(|id| (id, k)));
                if r.host {
                    e.hosts.insert(k.1, k.0);
                }
                e.cache.insert(k, Entry { map: r.map, used: r.used, up: r.up, cur: r.cur, new: r.new, event: r.event, ..Entry::default() });
            }
            "shortcut" => {
                let r: ShortcutRecord = r.get()?;
                let p = r.prefix;
                e.start([(T::Expiring(p), r.expires), (T::Purge(p), r.purge), (T::Retry(p), r.retry)]);
                e.requests.extend(r.request.map(|id| (id, Request::Shortcut(p))));
                e.shortcuts.insert(p, Shortcut { addr: r.addr, kind: r.kind, cache: r.cache, hold: r.hold, retry: r.wait, expiring: r.expiring, request: r.request });
                ways.push((p, r.way));
            }
            "route" => {
                let r: RouteRecord = r.get()?;
                if e.routes.get(&r.prefix).is_none() {
                    e.routes.set(r.prefix, r.behind);
                }
                e.installed.insert(r.prefix, r.to);
            }
            _ => other(r)?,
        }
    }
    e.connect_all()?;
    // There may have been changes that the old process has not heard of.
    for (p, way) in ways {
        let is = e.shortcuts[&p].addr.and_then(|a| e.routes.lookup(a));
        if is != way {
            e.purge(p, is.is_none() || e.shortcuts[&p].cache.is_none(), now);
        }
    }
    Ok(())
}

impl Engine {
    fn start<const N: usize>(&mut self, timers: [(T, Option<Instant>); N]) {
        timers.into_iter().for_each(|(t, at)| at.into_iter().for_each(|at| self.timers.set(t, at)));
    }

    fn adopt_interface(&mut self, r: InterfaceRecord, conf: &Config, now: Instant) {
        let ix = r.ifindex;
        let c = conf.ifs.get(&r.name).map(|c| c.1.clone()).unwrap_or_default();
        let mut f = Iface { name: r.name, nbma: r.nbma, nat: r.nat, enabled: r.enabled, auth: c.token(), protection: c.protection, side: Default::default() };
        self.linked.extend(r.linked.map(|l| (ix, l)));
        for ((d, r), conf) in f.side.iter_mut().zip(r.sides).zip(c.family) {
            *d = Side { conf, on: r.on, addr: r.addr, mtu: r.mtu, servers: vec![] };
            for s in r.servers {
                // If there is no time, the old process waits for an answer that this one will not get.
                self.timers.set(T::Resolve(ix, s.id), s.resolve.unwrap_or(now));
                let mut server = Server { id: s.id, proto: s.proto, name: s.name, hub: s.hub, regs: Default::default() };
                for g in s.registrations {
                    self.start([(T::Register(ix, s.id, g.nbma), g.register), (T::Unanswered(ix, s.id, g.nbma), g.unanswered)]);
                    self.requests.extend(g.request.map(|id| (id, Request::Register(ix, s.id, g.nbma))));
                    server.regs.insert(g.nbma, Registration { proto: g.proto, timeout: g.timeout, request: g.request });
                }
                d.servers.push(server);
            }
        }
        self.ifs.insert(ix, f);
    }

    /// What refers to what, the other way round.
    fn connect_all(&mut self) -> io::Result<()> {
        let e = |a: &IpAddr| io::Error::other(format!("nothing is known about the peer {a}"));
        for (&(ix, a), x) in &self.cache {
            if let Some(p) = x.cur.peer {
                self.peers.get_mut(&(ix, p)).ok_or_else(|| e(&p))?.cur.insert(a);
            }
            if let Some(p) = x.new.and_then(|b| b.peer) {
                self.peers.get_mut(&(ix, p)).ok_or_else(|| e(&p))?.new.insert(a);
            }
        }
        for (&ix, f) in &self.ifs {
            for s in f.side.iter().flat_map(|d| &d.servers) {
                for a in s.regs.keys() {
                    self.peers.get_mut(&(ix, *a)).ok_or_else(|| e(a))?.regs.insert(s.id);
                }
            }
        }
        for (p, x) in &self.shortcuts {
            if let Some(c) = x.cache.and_then(|k| self.cache.get_mut(&k)) {
                c.shortcuts.insert(*p);
            }
        }
        Ok(())
    }

    /// Everything but what is to be done, to be compared.
    #[cfg(test)]
    pub(crate) fn all(&self) -> String {
        use std::collections::BTreeMap;
        let sorted = |t: &dyn Fn() -> Vec<String>| {
            let mut v = t();
            v.sort();
            v.join("\n")
        };
        [
            format!("{:#?}\n{:#?}\n{:#?}\n{:#?}\n{:#?}", self.ifs, self.cache, self.peers, self.vcs, self.shortcuts),
            format!("{:?}\n{:?}\n{} {:?} {}", self.installed, self.linked, self.last, self.debug, self.ask),
            format!("{:?}\n{:?}", self.sas.iter().collect::<BTreeMap<_, _>>(), self.hosts.iter().collect::<BTreeMap<_, _>>()),
            format!("{:?}\n{:?}", self.requests.iter().map(|(k, v)| (k, format!("{v:?}"))).collect::<BTreeMap<_, _>>(), self.events.iter().collect::<BTreeMap<_, _>>()),
            sorted(&|| self.timers.iter().map(|t| format!("{t:?}")).collect()),
            sorted(&|| self.routes.iter().map(|r| format!("{r:?}")).collect()),
        ]
        .join("\n")
    }
}
