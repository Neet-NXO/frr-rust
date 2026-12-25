//! The OSPF API: other programs watch the database of OSPFv2 and originate opaque LSAs
//! of their own (RFC 5250). Messages are those of FRR's ospfd, so its clients work.
//!
//! The [`Server`] knows the clients, the engine what they originate. A client has two
//! connections: requests and their answers on one, notifications on the other.

use crate::engine::*;
use crate::lsa::*;
use crate::opaque::{EXT_LINK, EXT_PREFIX, GRACE, INTER_AS, ROUTER_INFO, TE};
use igp::wire::{Rd, Wr};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub mod net;

pub const PORT: u16 = 2607;
pub const VERSION: u8 = 1;
/// Before each message: version, type, length of what follows, sequence number.
pub const HEAD: usize = 8;

/// Requests.
pub const REGISTER_TYPE: u8 = 1;
pub const UNREGISTER_TYPE: u8 = 2;
pub const REGISTER_EVENT: u8 = 3;
pub const SYNC_LSDB: u8 = 4;
pub const ORIGINATE: u8 = 5;
pub const DELETE: u8 = 6;
pub const SYNC_REACHABLE: u8 = 7;
pub const SYNC_ISM: u8 = 8;
pub const SYNC_NSM: u8 = 9;
pub const SYNC_ROUTER_ID: u8 = 19;
/// Answers and notifications.
pub const REPLY: u8 = 10;
pub const READY: u8 = 11;
pub const LSA_UPDATE: u8 = 12;
pub const LSA_DELETE: u8 = 13;
pub const NEW_IF: u8 = 14;
pub const DEL_IF: u8 = 15;
pub const ISM_CHANGE: u8 = 16;
pub const NSM_CHANGE: u8 = 17;
pub const REACHABLE_CHANGE: u8 = 18;
pub const ROUTER_ID_CHANGE: u8 = 20;

/// Results of requests.
pub const OK: i8 = 0;
pub const NO_INTERFACE: i8 = -1;
pub const NO_AREA: i8 = -2;
pub const NO_LSA: i8 = -3;
pub const ILLEGAL_TYPE: i8 = -4;
pub const IN_USE: i8 = -5;
pub const NOT_REGISTERED: i8 = -6;
pub const ERROR: i8 = -9;

/// Router ids in one message.
const MAX_IDS: usize = 8000;
/// The largest LSA that fits into a packet.
const MAX_LSA: usize = 65400;

type Areas<'a> = &'a [u32];

/// What the engine tells its watchers.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Iface { addr: u32, area: u32, up: bool },
    Ism { addr: u32, area: u32, state: u8 },
    Nsm { addr: u32, nbr: u32, rid: u32, state: u8 },
    /// `addr` for those of link scope, `area` for all but those of the whole domain.
    Lsa { gone: bool, addr: u32, area: u32, own: bool, data: Arc<[u8]> },
    /// LSAs of this type can go out now, on this interface or in this area.
    Ready { kind: u16, at: u32 },
    /// Routers to which there is a way.
    Reachable(BTreeSet<u32>),
    RouterId(u32),
}

/// One client's own LSA, by scope, type and id.
type Given = BTreeMap<(Scope, u16, u32), Vec<u8>>;

/// The engine's part.
#[derive(Serialize, Deserialize, Default)]
pub struct Api {
    on: bool,
    /// What clients have registered.
    pub(crate) types: BTreeSet<(u16, u8)>,
    given: Given,
    /// As last reported.
    reachable: BTreeSet<u32>,
}

/// Types that the engine itself uses.
fn reserved(kind: u16, t: u32) -> bool {
    match kind {
        v2::OPAQUE_LINK => t == GRACE,
        v2::OPAQUE_AREA => matches!(t, TE | ROUTER_INFO | INTER_AS | EXT_PREFIX | EXT_LINK),
        _ => matches!(t, ROUTER_INFO | INTER_AS | EXT_PREFIX),
    }
}

fn v4(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(a) => a.into(),
        _ => 0,
    }
}

fn ism(s: IfState) -> u8 {
    s as u8 + 1
}

fn nsm(s: NbrState) -> u8 {
    s as u8 + 2
}

impl Engine {
    pub fn set_api(&mut self, on: bool) {
        self.api.on = on;
    }

    pub fn has_api(&self) -> bool {
        self.api.on
    }

    fn api_tell(&mut self, e: Event) {
        self.out.push(Out::Api(e));
    }

    pub(crate) fn api_if(&mut self, i: IfId) {
        let Some(f) = self.ifs.get(&i).filter(|_| self.api.on) else { return };
        self.api_tell(Event::Ism { addr: v4(f.addr), area: f.area, state: ism(f.state) });
    }

    pub(crate) fn api_nbr(&mut self, i: IfId, n: NbrId) {
        let Some(f) = self.ifs.get(&i).filter(|_| self.api.on) else { return };
        let Some(x) = f.nbrs.get(&n) else { return };
        let (addr, area, full) = (v4(f.addr), f.area, x.state == NbrState::Full && x.options & v2::O_O != 0);
        self.api_tell(Event::Nsm { addr, nbr: v4(x.addr), rid: x.rid, state: nsm(x.state) });
        if full {
            for (kind, at) in [(v2::OPAQUE_LINK, addr), (v2::OPAQUE_AREA, area), (v2::OPAQUE_AS, 0)] {
                self.api_tell(Event::Ready { kind, at });
            }
        }
    }

    pub(crate) fn api_new_if(&mut self, i: IfId, new_area: bool) {
        let Some(f) = self.ifs.get(&i).filter(|_| self.api.on) else { return };
        let (addr, area) = (v4(f.addr), f.area);
        self.api_tell(Event::Iface { addr, area, up: true });
        self.api_tell(Event::Ready { kind: v2::OPAQUE_LINK, at: addr });
        if new_area {
            self.api_tell(Event::Ready { kind: v2::OPAQUE_AREA, at: area });
        }
    }

    /// An interface is gone.
    pub(crate) fn api_del_if(&mut self, i: IfId, f: &Iface) {
        if !self.api.on {
            return;
        }
        self.api_tell(Event::Iface { addr: v4(f.addr), area: f.area, up: false });
        // An area may come back; an interface would be another one.
        self.api.given.retain(|k, _| k.0 != Scope::Link(i));
    }

    pub(crate) fn api_lsa(&mut self, k: &DbKey, gone: bool) {
        if !self.api.on {
            return;
        }
        if let Some(e) = self.lsa(k).map(|l| self.api_event(k, l, gone)) {
            self.api_tell(e);
        }
    }

    fn api_event(&self, k: &DbKey, l: &Lsa, gone: bool) -> Event {
        let f = match k.0 {
            Scope::Link(i) => self.ifs.get(&i),
            _ => None,
        };
        let area = match k.0 {
            Scope::Area(a) => a,
            _ => f.map_or(0, |f| f.area),
        };
        let mut data = l.data.to_vec();
        data[..2].copy_from_slice(&l.age(self.now).to_be_bytes());
        Event::Lsa { gone, addr: f.map_or(0, |f| v4(f.addr)), area, own: l.own, data: data.into() }
    }

    /// After each calculation.
    pub(crate) fn api_routers(&mut self) {
        if self.api.on {
            let now = self.api_reachable();
            if now != self.api.reachable {
                self.api.reachable = now.clone();
                self.api_tell(Event::Reachable(now));
            }
        }
    }

    fn api_reachable(&self) -> BTreeSet<u32> {
        self.areas.values().flat_map(|a| a.spf.routers.keys().copied()).filter(|r| *r != self.rid).collect()
    }

    pub(crate) fn api_rid(&mut self) {
        if self.api.on {
            self.api_tell(Event::RouterId(self.rid));
        }
    }

    /// Add what clients have given us.
    pub(crate) fn api_lsas(&self, want: &mut BTreeMap<DbKey, (u8, Vec<u8>)>) {
        want.extend(self.api.given.iter().map(|((s, kind, id), b)| ((*s, LsaKey { kind: *kind, id: *id, adv: self.rid }), (self.api_options(*s), b.clone()))));
    }

    fn api_options(&self, s: Scope) -> u8 {
        let area = match s {
            Scope::Area(a) => Some(a),
            Scope::Link(i) => self.ifs.get(&i).map(|f| f.area),
            Scope::As => None,
        };
        area.map_or(0, |a| self.opaque_options(a)) | v2::O_O as u8
    }

    /// Where a client wants an LSA of this type: by the address of an interface, or the area.
    fn api_scope(&self, kind: u16, addr: u32, area: u32) -> Result<Scope, i8> {
        match kind {
            v2::OPAQUE_LINK => self.ifs.iter().find(|(_, f)| f.vlink.is_none() && v4(f.addr) == addr).map(|(i, _)| Scope::Link(*i)).ok_or(NO_INTERFACE),
            v2::OPAQUE_AREA => self.areas.contains_key(&area).then_some(Scope::Area(area)).ok_or(NO_AREA),
            v2::OPAQUE_AS => Ok(Scope::As),
            _ => Err(ILLEGAL_TYPE),
        }
    }

    fn api_give(&mut self, s: Scope, kind: u16, id: u32, body: Vec<u8>) {
        self.api.given.insert((s, kind, id), body.clone());
        // Otherwise it is done when we can.
        if self.rid != 0 && !self.restarting && self.conf.opaque {
            self.put_own((s, LsaKey { kind, id, adv: self.rid }), self.api_options(s), body);
        }
    }

    fn api_take(&mut self, s: Scope, kind: u16, id: u32, short: bool) -> Result<(), i8> {
        let k = (s, LsaKey { kind, id, adv: self.rid });
        let given = self.api.given.remove(&(s, kind, id)).is_some();
        let live = self.lsa(&k).filter(|l| !l.max_aged(self.now)).map(|l| (l.hdr().options(), l.hdr().seq()));
        match live {
            Some((opt, seq)) if short && seq < MAX_SEQ => {
                self.pending.remove(&k);
                self.timers.cancel(T::Pending(k));
                self.install(k, build(false, k.1, opt, seq + 1, MAX_AGE, &[]), true);
                self.flood(k, None);
            }
            _ => self.withdraw_own(k),
        }
        if given || live.is_some() { Ok(()) } else { Err(NO_LSA) }
    }

    /// Withdraw all LSAs of a type.
    fn api_drop(&mut self, kind: u16, t: u8) {
        let mine = |id: u32| id >> 24 == t as u32;
        let keys: Vec<_> = self.api.given.keys().filter(|k| k.1 == kind && mine(k.2)).copied().collect();
        for (s, kind, id) in keys {
            let _ = self.api_take(s, kind, id, false);
        }
    }

    /// The whole database, or only some areas of it.
    fn api_all(&self, f: &Filter) -> Vec<Event> {
        let areas = self.areas.iter().map(|(a, x)| (Scope::Area(*a), &x.db));
        let links = self.ifs.iter().map(|(i, x)| (Scope::Link(*i), &x.db));
        let all = areas.chain(links).chain([(Scope::As, &self.as_db)]);
        let events = all.flat_map(|(s, db)| db.0.iter().map(move |(k, l)| self.api_event(&(s, *k), l, false)));
        events.filter(|e| f.wants(e)).collect()
    }
}

/// Which LSAs a client is interested in.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
struct Filter {
    /// A bit for each type.
    types: u16,
    /// 0: from others, 1: from us, 2: all.
    origin: u8,
    /// None: all of them.
    areas: Vec<u32>,
}

impl Filter {
    fn parse(b: &[u8]) -> Option<Filter> {
        let mut r = Rd(b);
        let (types, origin, n) = (r.u16()?, r.u8()?, r.u8()?);
        let areas = (0..n).map(|_| r.u32()).collect::<Option<_>>()?;
        Some(Filter { types, origin, areas })
    }

    fn wants(&self, e: &Event) -> bool {
        let Event::Lsa { area, own, data, .. } = e else { return true };
        let kind = data[3] as u16;
        let all = matches!(kind, v2::EXTERNAL | v2::OPAQUE_AS);
        (all || self.areas.is_empty() || self.areas.contains(area)) && (1..=16).contains(&kind) && self.types >> (kind - 1) & 1 != 0 && (self.origin == 2 || self.origin == *own as u8)
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Client {
    types: BTreeSet<(u16, u8)>,
    filter: Filter,
}

/// A message for a client. `answer`: on the connection for requests.
#[derive(Clone, Debug)]
pub struct ToClient {
    pub client: u32,
    pub answer: bool,
    pub msg: Vec<u8>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Server {
    clients: BTreeMap<u32, Client>,
    reachable: BTreeSet<u32>,
    #[serde(skip)]
    pub out: Vec<ToClient>,
}

pub fn message(kind: u8, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut b = vec![VERSION, kind];
    b.p16(body.len() as u16);
    b.p32(seq);
    b.put(body);
    b
}

/// Cut the first message off `b`: type, sequence number, body.
pub fn split(b: &[u8]) -> Result<Option<(u8, u32, &[u8], usize)>, &'static str> {
    let mut r = Rd(b);
    let (Some(v), Some(kind), Some(len), Some(seq)) = (r.u8(), r.u8(), r.u16(), r.u32()) else { return Ok(None) };
    if v != VERSION {
        return Err("unknown version of the OSPF API");
    }
    Ok(r.take(len as usize).map(|body| (kind, seq, body, HEAD + len as usize)))
}

fn encode(e: &Event, seq: u32) -> Vec<u8> {
    let mut b = vec![];
    let kind = match e {
        Event::Iface { addr, area, up } => {
            b.p32(*addr);
            if *up {
                b.p32(*area);
            }
            if *up { NEW_IF } else { DEL_IF }
        }
        Event::Ism { addr, area, state } => {
            [*addr, *area].iter().for_each(|x| b.p32(*x));
            b.put(&[*state, 0, 0, 0]);
            ISM_CHANGE
        }
        Event::Nsm { addr, nbr, rid, state } => {
            [*addr, *nbr, *rid].iter().for_each(|x| b.p32(*x));
            b.put(&[*state, 0, 0, 0]);
            NSM_CHANGE
        }
        Event::Lsa { gone, addr, area, own, data } => {
            [*addr, *area].iter().for_each(|x| b.p32(*x));
            b.put(&[*own as u8, 0, 0, 0]);
            b.put(data);
            if *gone { LSA_DELETE } else { LSA_UPDATE }
        }
        Event::RouterId(r) => {
            b.p32(*r);
            ROUTER_ID_CHANGE
        }
        // Those depend on the client.
        Event::Ready { .. } | Event::Reachable(_) => return vec![],
    };
    message(kind, seq, &b)
}

fn ready(kind: u16, t: u8, at: u32) -> Vec<u8> {
    let mut b = vec![kind as u8, t, 0, 0];
    b.p32(at);
    message(READY, 0, &b)
}

/// First what is new, then what is gone.
fn reachable(seq: u32, add: Areas, remove: Areas) -> Vec<Vec<u8>> {
    let all: Vec<(bool, u32)> = add.iter().map(|r| (true, *r)).chain(remove.iter().map(|r| (false, *r))).collect();
    let one = |l: &[(bool, u32)]| {
        let n = l.iter().filter(|x| x.0).count();
        let mut b = vec![];
        b.p16(n as u16);
        b.p16((l.len() - n) as u16);
        l.iter().for_each(|x| b.p32(x.1));
        message(REACHABLE_CHANGE, seq, &b)
    };
    all.chunks(MAX_IDS).map(one).collect()
}

impl Server {
    pub fn has_clients(&self) -> bool {
        !self.clients.is_empty()
    }

    pub fn open(&mut self, client: u32) {
        self.clients.insert(client, Client { filter: Filter { origin: 2, ..Default::default() }, ..Default::default() });
    }

    /// Whatever it has originated goes with it.
    pub fn close(&mut self, client: u32, mut e: Option<&mut Engine>) {
        for (kind, t) in self.clients.remove(&client).into_iter().flat_map(|c| c.types) {
            if let Some(e) = &mut e {
                e.api_drop(kind, t);
            }
        }
    }

    fn put(&mut self, client: u32, answer: bool, msg: Vec<u8>) {
        self.out.push(ToClient { client, answer, msg });
    }

    pub fn event(&mut self, e: Event) {
        match &e {
            Event::Ready { kind, at } => {
                let all: Vec<_> = self.clients.iter().flat_map(|(i, c)| c.types.iter().filter(|t| t.0 == *kind).map(|t| (*i, t.1))).collect();
                all.into_iter().for_each(|(c, t)| self.put(c, false, ready(*kind, t, *at)));
            }
            Event::Reachable(now) => {
                let old = std::mem::replace(&mut self.reachable, now.clone());
                let (add, gone): (Vec<_>, Vec<_>) = (now.difference(&old).copied().collect(), old.difference(now).copied().collect());
                for m in reachable(0, &add, &gone) {
                    self.clients.keys().copied().collect::<Vec<_>>().into_iter().for_each(|c| self.put(c, false, m.clone()));
                }
            }
            _ => {
                let to: Vec<u32> = self.clients.iter().filter(|(_, c)| c.filter.wants(&e)).map(|(i, _)| *i).collect();
                if !to.is_empty() {
                    let m = encode(&e, 0);
                    to.into_iter().for_each(|c| self.put(c, false, m.clone()));
                }
            }
        }
    }

    /// The engine is another one, or there is none any more. `first`: nobody has heard
    /// anything of it yet.
    pub fn engine(&mut self, e: Option<&mut Engine>, first: bool) {
        let now = e.as_ref().map_or_else(BTreeSet::new, |e| e.api_reachable());
        if first {
            self.reachable = now;
        } else {
            self.event(Event::Reachable(now));
        }
        let Some(e) = e else { return };
        e.set_api(self.has_clients());
        self.tell_types(e);
        e.api.reachable = self.reachable.clone();
        for t in self.ready_now(e) {
            self.event(t);
        }
    }

    fn ready_now(&self, e: &Engine) -> Vec<Event> {
        let link = e.ifs.values().filter(|f| f.vlink.is_none()).map(|f| (v2::OPAQUE_LINK, v4(f.addr)));
        let area = e.areas.keys().map(|a| (v2::OPAQUE_AREA, *a));
        link.chain(area).chain([(v2::OPAQUE_AS, 0)]).map(|(kind, at)| Event::Ready { kind, at }).collect()
    }

    pub fn request(&mut self, client: u32, kind: u8, seq: u32, body: &[u8], e: Option<&mut Engine>) {
        let r = self.answer(client, kind, seq, body, e);
        self.put(client, true, message(REPLY, seq, &[r as u8, 0, 0, 0]));
    }

    fn answer(&mut self, client: u32, kind: u8, seq: u32, b: &[u8], e: Option<&mut Engine>) -> i8 {
        let mut r = Rd(b);
        match kind {
            REGISTER_TYPE | UNREGISTER_TYPE => {
                let (Some(k), Some(t)) = (r.u8(), r.u8()) else { return ERROR };
                let k = k as u16;
                if kind == UNREGISTER_TYPE {
                    if !self.clients.get_mut(&client).is_some_and(|c| c.types.remove(&(k, t))) {
                        return NOT_REGISTERED;
                    }
                    if let Some(e) = e {
                        e.api_drop(k, t);
                    }
                    return OK;
                }
                if !(v2::OPAQUE_LINK..=v2::OPAQUE_AS).contains(&k) {
                    return ILLEGAL_TYPE;
                }
                if reserved(k, t as u32) || self.clients.values().any(|c| c.types.contains(&(k, t))) {
                    return IN_USE;
                }
                if let Some(c) = self.clients.get_mut(&client) {
                    c.types.insert((k, t));
                }
                for x in e.map_or(vec![], |e| self.ready_now(e)) {
                    if let Event::Ready { kind, at } = x {
                        if kind == k {
                            self.put(client, false, ready(k, t, at));
                        }
                    }
                }
                OK
            }
            REGISTER_EVENT => {
                let Some(f) = Filter::parse(b) else { return ERROR };
                if let Some(c) = self.clients.get_mut(&client) {
                    c.filter = f;
                }
                OK
            }
            SYNC_LSDB => {
                let Some(f) = Filter::parse(b) else { return ERROR };
                e.map_or(vec![], |e| e.api_all(&f)).iter().for_each(|x| self.put(client, false, encode(x, seq)));
                OK
            }
            SYNC_REACHABLE => {
                let all: Vec<u32> = e.map_or_else(BTreeSet::new, |e| e.api_reachable()).into_iter().collect();
                reachable(seq, &all, &[]).into_iter().for_each(|m| self.put(client, false, m));
                OK
            }
            SYNC_ISM | SYNC_NSM => {
                let Some(e) = e else { return OK };
                for f in e.ifs.values() {
                    let addr = v4(f.addr);
                    if kind == SYNC_ISM {
                        self.put(client, false, encode(&Event::Ism { addr, area: f.area, state: ism(f.state) }, seq));
                        continue;
                    }
                    for n in f.nbrs.values() {
                        self.put(client, false, encode(&Event::Nsm { addr, nbr: v4(n.addr), rid: n.rid, state: nsm(n.state) }, seq));
                    }
                }
                OK
            }
            SYNC_ROUTER_ID => {
                if let Some(e) = e {
                    self.put(client, false, encode(&Event::RouterId(e.rid), seq));
                }
                OK
            }
            ORIGINATE => {
                let Some(e) = e else { return OK };
                let (Some(addr), Some(area), lsa) = (r.u32(), r.u32(), r.0) else { return ERROR };
                if lsa.len() < HDR {
                    return ERROR;
                }
                let (len, k) = (Hdr(lsa).len(), Hdr(lsa).key(false));
                if len < HDR || len >= MAX_LSA || len % 4 != 0 || len > lsa.len() {
                    return ERROR;
                }
                let s = match e.api_scope(k.kind, addr, area) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
                if !self.registered(client, k.kind, k.id) {
                    return NOT_REGISTERED;
                }
                e.api_give(s, k.kind, k.id, lsa[HDR..len].to_vec());
                OK
            }
            DELETE => {
                let Some(e) = e else { return OK };
                let (Some(at), Some(kind), Some(t), Some(_), Some(flags), Some(id)) = (r.u32(), r.u8(), r.u8(), r.u8(), r.u8(), r.u32()) else { return ERROR };
                let (kind, id) = (kind as u16, (t as u32) << 24 | id & 0xff_ffff);
                let s = match e.api_scope(kind, at, at) {
                    Ok(s) => s,
                    Err(NO_AREA) if self.registered(client, kind, id) => {
                        // It must not come back with the area.
                        e.api.given.remove(&(Scope::Area(at), kind, id));
                        return NO_AREA;
                    }
                    Err(e) => return e,
                };
                if !self.registered(client, kind, id) {
                    return NOT_REGISTERED;
                }
                e.api_take(s, kind, id, flags & 1 != 0).err().unwrap_or(OK)
            }
            _ => ERROR,
        }
    }

    fn registered(&self, client: u32, kind: u16, id: u32) -> bool {
        self.clients.get(&client).is_some_and(|c| c.types.contains(&(kind, (id >> 24) as u8)))
    }

    /// The engine needs to know when it shows LSAs.
    pub(crate) fn tell_types(&self, e: &mut Engine) {
        e.api.types = self.clients.values().flat_map(|c| c.types.iter().copied()).collect();
    }
}

/// The name of a result.
pub fn error_name(e: i8) -> &'static str {
    match e {
        OK => "OK",
        NO_INTERFACE => "no such interface",
        NO_AREA => "no such area",
        NO_LSA => "no such LSA",
        ILLEGAL_TYPE => "illegal LSA type",
        IN_USE => "opaque type in use",
        NOT_REGISTERED => "opaque type not registered",
        -7 => "not ready",
        -8 => "no memory",
        ERROR => "error",
        _ => "undefined",
    }
}

/// An address for people.
pub(crate) fn dotted(a: u32) -> Ipv4Addr {
    a.into()
}
