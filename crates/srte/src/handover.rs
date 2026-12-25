//! A new process takes the place of this one: see [`module_api::handover`].
//!
//! It goes on with the connections to the servers and with everything that was agreed upon in
//! the sessions: numbers of paths and requests, what each server has been told and what it is
//! responsible for. Policies and labels are in the RIB and stay there.
//!
//! Nobody says anything meanwhile, as servers wait for some seconds at least.

use crate::config::{Config, Constraints, PolicyKey};
use crate::manager::Conn;
use crate::packet::{self, Body, Hop, Message};
use crate::pcep::{Engine, Peer, Request, Server, State, Timer};
use crate::policy::{Created, PathKey, Policies};
use crate::ted;
use module_api::handover::{bytes, time, In, Out, Record};
use proto_rt::Sock;
use rib_api::Labels;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::time::{Instant, SystemTime};
use ted_api::{Event, Topology, View};

// The names of the fields of these, and of those from other modules in them, are what the next
// version reads and what this one reads of the last. More can be added with
// `#[serde(default)]`. The configuration is not among them, and nothing that follows from the
// rest. What PCEP has a form for is written like that.

#[derive(Serialize, Deserialize)]
struct At(#[serde(with = "time")] Instant);
#[derive(Serialize, Deserialize)]
struct Bytes(#[serde(with = "bytes")] Vec<u8>);

/// A map as a list, as names are the only keys that maps can have.
pub mod pairs {
    use super::*;

    pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(m: &BTreeMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m)
    }
    pub fn deserialize<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>, D: Deserializer<'a>>(d: D) -> Result<BTreeMap<K, V>, D::Error> {
        Ok(Vec::deserialize(d)?.into_iter().collect())
    }
}

/// Record "srte".
#[derive(Serialize, Deserialize)]
struct Head {
    /// The server that is responsible for paths.
    best: Option<String>,
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
    timers: Vec<(Timer, At)>,
}

/// Record "server", with the socket if there is a connection.
#[derive(Serialize, Deserialize)]
struct ServerRecord {
    name: String,
    state: State,
    connection: Option<Connection>,
    retries: u32,
    asked: Option<(u8, u8)>,
    corrected: (bool, bool),
    /// Its open message.
    open: Bytes,
    session: u8,
    since: Option<SystemTime>,
    local: Option<SocketAddr>,
    ids: Vec<(PathKey, u32)>,
    next_id: u32,
    next_request: u32,
    /// Number, path and tries.
    requests: Vec<(u32, PathKey, u32)>,
    failed: Vec<(PathKey, Constraints)>,
    computed: Vec<(PathKey, Constraints)>,
    /// The last report about each path.
    told: Vec<(PathKey, Bytes)>,
    returned: Vec<PathKey>,
    changes: Vec<(PathKey, u32)>,
    failed_before: bool,
    strange: Vec<At>,
    input: Bytes,
    counters: [Vec<u32>; 2],
}

#[derive(Serialize, Deserialize)]
struct Connection {
    connecting: bool,
    out: Bytes,
}

/// Record "policies".
#[derive(Serialize, Deserialize)]
struct PoliciesRecord {
    /// Segments from servers, as an ERO.
    given: Vec<(PathKey, Bytes, String)>,
    created: Vec<(PathKey, Created)>,
    /// What the RIB has.
    installed: Vec<(PolicyKey, Labels)>,
    up: Vec<PolicyKey>,
    binding: Vec<Binding>,
}

#[derive(Serialize, Deserialize)]
struct Binding {
    label: u32,
    /// The RIB has given it to us.
    ours: bool,
    to: Option<Labels>,
}

/// Record "topology": the update that has one of them, as between processes.
#[derive(Serialize, Deserialize)]
struct Update(Bytes);

fn message(kind: u8, objects: Vec<packet::Object>) -> Bytes {
    Bytes(Message::new(kind, objects).encode())
}

fn objects(b: &Bytes) -> io::Result<Vec<packet::Object>> {
    Message::decode(&b.0).map(|m| m.objects).map_err(|_| invalid("not a message of PCEP"))
}

fn invalid(e: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

pub(crate) fn write(to: &mut Out, e: &Engine, p: &Policies, conns: &BTreeMap<String, Conn>, view: &View) -> io::Result<()> {
    let timers = e.timers.iter().map(|(t, at)| (t.clone(), At(at))).collect();
    to.put("srte", &Head { best: e.best.clone(), v4: e.ids.0, v6: e.ids.1, timers })?;
    for (name, p) in &e.peers {
        let c = conns.get(name);
        let r = ServerRecord {
            name: name.clone(),
            state: p.state,
            connection: c.map(|c| Connection { connecting: c.connecting, out: Bytes(c.out.clone()) }),
            retries: p.retries,
            asked: p.asked,
            corrected: p.corrected,
            open: message(packet::OPEN, vec![Body::Open { keepalive: p.keepalive, dead: p.dead, session: 0, can: p.can.clone() }.into()]),
            session: p.session,
            since: p.since,
            local: p.local,
            ids: p.ids.iter().map(|(k, id)| (*k, *id)).collect(),
            next_id: p.next_id,
            next_request: p.next_request,
            requests: p.requests.iter().map(|(id, r)| (*id, r.key, r.tries)).collect(),
            failed: p.failed.clone().into_iter().collect(),
            computed: p.computed.clone().into_iter().collect(),
            told: p.told.iter().map(|(k, o)| (*k, message(packet::REPORT, o.clone()))).collect(),
            returned: p.returned.iter().copied().collect(),
            changes: p.changes.iter().map(|(k, id)| (*k, *id)).collect(),
            failed_before: p.failed_before,
            strange: p.strange.iter().map(|t| At(*t)).collect(),
            input: Bytes(p.input.clone()),
            counters: p.counters.map(|c| c.to_vec()),
        };
        let fds: Vec<_> = c.iter().map(|c| c.sock.as_fd()).collect();
        to.put_with("server", &r, &fds)?;
    }
    let route = |h: &Vec<Hop>| message(packet::UPDATE, vec![Body::Route(h.clone()).into()]);
    let r = PoliciesRecord {
        given: p.given.iter().map(|(k, (h, server))| (*k, route(h), server.clone())).collect(),
        created: p.created.clone().into_iter().collect(),
        installed: p.installed.clone().into_iter().collect(),
        up: p.up.iter().copied().collect(),
        binding: p.binding.iter().map(|(label, b)| Binding { label: *label, ours: b.is_some(), to: b.flatten() }).collect(),
    };
    to.put("policies", &r)?;
    for (origin, t) in &view.0 {
        let mut b = vec![];
        rib_api::wire::put(&Event::Update { origin: origin.clone(), changes: t.changes_since(&Topology::default()) }, &mut b);
        to.put("topology", &Update(Bytes(b)))?;
    }
    Ok(())
}

/// What there is to do for a new process with this configuration. All of the RIB is as it
/// should be, and so is what the servers know.
pub(crate) fn read(from: &mut In, conf: &Config, mut servers: BTreeMap<String, Server>, e: &mut Engine, p: &mut Policies, conns: &mut BTreeMap<String, Conn>) -> io::Result<View> {
    let mut view = View::default();
    while let Some(mut r) = from.next()? {
        match r.kind() {
            "srte" => {
                let h: Head = r.get()?;
                e.best = h.best;
                e.ids = (h.v4, h.v6);
                e.timers = h.timers.into_iter().map(|(t, At(at))| (t, at)).collect();
            }
            "server" => {
                let (name, peer, conn) = server(&mut r, &mut servers)?;
                e.peers.insert(name.clone(), peer);
                conns.extend(conn.map(|c| (name, c)));
            }
            "policies" => {
                let r: PoliciesRecord = r.get()?;
                for (k, b, server) in r.given {
                    let Some(Body::Route(hops)) = objects(&b)?.into_iter().next().map(|o| o.body) else { return Err(invalid("a path without segments")) };
                    p.given.insert(k, (hops, server));
                }
                p.created = r.created.into_iter().collect();
                p.installed = r.installed.into_iter().collect();
                p.up = r.up.into_iter().collect();
                p.binding = r.binding.into_iter().map(|b| (b.label, b.ours.then_some(b.to))).collect();
            }
            "topology" => {
                let e = rib_api::wire::get::<Event>(&r.get::<Update>()?.0 .0);
                let Some(e @ Event::Update { .. }) = e else { return Err(invalid("not a topology")) };
                let Event::Update { origin, .. } = &e else { continue };
                view.handle(origin.protocol, e);
            }
            _ => r.unknown()?,
        }
    }
    p.known = ted::merge(&view);
    p.refresh(conf);
    e.paths = p.paths();
    Ok(view)
}

fn server(from: &mut Record, servers: &mut BTreeMap<String, Server>) -> io::Result<(String, Peer, Option<Conn>)> {
    let r: ServerRecord = from.get()?;
    let server = servers.remove(&r.name).ok_or_else(|| invalid("a server that is not configured"))?;
    if (r.state == State::Idle) != r.connection.is_none() {
        return Err(invalid("a session without a connection, or the other way round"));
    }
    let conn = match r.connection {
        Some(c) => Some(Conn { sock: Sock::from_fd(from.fd()?, server.address.is_ipv6(), 0), token: 0, connecting: c.connecting, out: c.out.0 }),
        None => None,
    };
    let Some(Body::Open { keepalive, dead, can, .. }) = objects(&r.open)?.into_iter().next().map(|o| o.body) else { return Err(invalid("not an open message")) };
    let mut p = Peer::new(server);
    (p.state, p.retries, p.asked, p.corrected) = (r.state, r.retries, r.asked, r.corrected);
    (p.keepalive, p.dead, p.can) = (keepalive, dead, can);
    (p.session, p.since, p.local) = (r.session, r.since, r.local);
    (p.next_id, p.next_request) = (r.next_id, r.next_request);
    p.ids = r.ids.into_iter().collect();
    p.requests = r.requests.into_iter().map(|(id, key, tries)| (id, Request { key, tries })).collect();
    p.failed = r.failed.into_iter().collect();
    p.computed = r.computed.into_iter().collect();
    for (k, b) in r.told {
        p.told.insert(k, objects(&b)?);
    }
    p.returned = r.returned.into_iter().collect();
    p.changes = r.changes.into_iter().collect();
    p.failed_before = r.failed_before;
    p.strange = r.strange.into_iter().map(|t| t.0).collect();
    p.input = r.input.0;
    for (to, from) in p.counters.iter_mut().zip(r.counters) {
        to.iter_mut().zip(from).for_each(|(a, b)| *a = b);
    }
    Ok((r.name, p, conn))
}
