//! An engine as a new process of the program gets it: see [`module_api::handover`].
//!
//! What is in the configuration, or follows from the database, is not written. LSAs are
//! those of the RFCs, the rest is what can be serialized of the engine's own types. The
//! names of all fields, here and there, are a format that other versions read: a new one needs
//! `#[serde(default)]`.
//!
//! The successor calculates the routes itself, and compares them with those that the old one
//! says to be in the RIB. So it finds what another version would do differently.

use crate::conf::{Conf, NetType};
use crate::engine::*;
use crate::lsa::*;
use igp::throttle::Throttle;
use igp::timer::Ms;
use module_api::handover::{bytes, Out as To, Record};
use rib_api::{InterfaceInfo, Prefix, RedistributedRoute, RouteAttrs, RouteBatch, VrfId};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

/// For how long the old process says hello while the new one takes over.
pub const LIMIT: Duration = Duration::from_secs(30);

/// Which engine it is. All that follows is about this one, until the next.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Head {
    pub v3: bool,
    pub instance: u16,
    pub vrf: String,
    pub vrf_id: u32,
    /// Greater than all that the old process will use.
    crypt_seq: u64,
    /// The routes that follow may not be all that the RIB knows.
    again: bool,
}

/// LSAs of one scope in a row, each with a [`Mark`] before it.
#[derive(Serialize, Deserialize)]
struct Lsas {
    scope: Scope,
    #[serde(with = "bytes")]
    data: Vec<u8>,
}

/// Since when it is there, when to refresh or to flush it (0: never), and flags.
type Mark = (Ms, Ms, u8);
const MARK: usize = 17;
const OWN: u8 = 1;
const NEW: u8 = 2;

/// What is in the RIB, and since when.
#[derive(Serialize, Deserialize)]
struct Installed {
    #[serde(with = "igp::wire::rib")]
    routes: RouteBatch,
    since: Vec<Ms>,
}

/// So much of it at once, so that the successor can begin.
const PIECE: usize = 1 << 18;
const ROUTES: usize = 10_000;

macro_rules! state {
    ($($(#[$a:meta])* $f:ident: $t:ty,)*) => {
        #[derive(Serialize)]
        struct Written<'a> { $($f: &'a $t),* }
        #[derive(Deserialize)]
        struct State { $($(#[$a])* $f: $t),* }

        impl Engine {
            fn state(&self) -> Written<'_> {
                Written { $($f: &self.$f),* }
            }
            fn take_state(&mut self, s: State) {
                $(self.$f = s.$f;)*
            }
        }
    };
}

state! {
    rid: u32,
    next_if: IfId,
    ifs: BTreeMap<IfId, Iface>,
    areas: BTreeMap<u32, Area>,
    abr: bool,
    asbr: bool,
    throttle: Throttle,
    pending: BTreeMap<DbKey, (u8, Vec<u8>)>,
    routes: crate::spf::Routes,
    started: Ms,
    stub_router: bool,
    restarting: bool,
    restart: Option<crate::gr::Restart>,
    #[serde(deserialize_with = "reason")]
    last_helped: Option<Reason>,
    quick: BTreeMap<(u32, IpAddr), Quick>,
    ldp_ready: BTreeSet<u32>,
    stats: Stats,
    ids: Ids,
    translating: BTreeSet<u32>,
    sr: crate::sr::Sr,
    api: crate::api::Api,
}

/// Reasons are part of the program: there are few.
pub(crate) fn reason<'a, D: Deserializer<'a>>(d: D) -> Result<Option<Reason>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(|s| &*s.leak()))
}

pub(crate) fn counters<'a, D: Deserializer<'a>>(d: D) -> Result<BTreeMap<Reason, u64>, D::Error> {
    Ok(BTreeMap::<String, u64>::deserialize(d)?.into_iter().map(|(k, n)| (&*k.leak(), n)).collect())
}

/// Of a map only the keys.
pub(crate) mod keys {
    use super::*;
    use serde::Serializer;
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(m: &BTreeMap<DbKey, Arc<[u8]>>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.keys())
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<BTreeMap<DbKey, Arc<[u8]>>, D::Error> {
        Ok(Vec::<DbKey>::deserialize(d)?.into_iter().map(|k| (k, Arc::from([]))).collect())
    }
}

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

impl Engine {
    fn dbs(&self) -> impl Iterator<Item = (Scope, &Db)> {
        let areas = self.areas.iter().map(|(a, x)| (Scope::Area(*a), &x.db));
        let links = self.ifs.iter().map(|(i, x)| (Scope::Link(*i), &x.db));
        areas.chain(links).chain([(Scope::As, &self.as_db)])
    }

    /// Everything. Nothing may be due, or wait to be sent.
    pub fn export(&self, to: &mut To) -> io::Result<()> {
        if self.deadline().is_some_and(|d| d <= self.now) {
            return Err(io::Error::other("there is something left to do"));
        }
        if self.stopping || self.is_prepared() {
            return Err(io::Error::other("it is about to restart, and its neighbors know that"));
        }
        let crypt_seq = self.seq_at(self.now + LIMIT.as_millis() as Ms);
        // Between a change and the next calculation some routes are neither the old nor the
        // new ones.
        let again = self.timers.active(T::Spf);
        to.put("engine", &Head { v3: self.v3, instance: self.conf.instance, vrf: self.conf.vrf.clone(), vrf_id: self.vrf.0, crypt_seq, again })?;
        to.put("state", &self.state())?;
        // The successor needs this first.
        to.flush()?;
        for (scope, db) in self.dbs() {
            let mut l = Lsas { scope, data: vec![] };
            for (k, x) in &db.0 {
                if l.data.len() >= PIECE {
                    to.put("lsas", &l)?;
                    l.data.clear();
                }
                l.data.extend(x.since.to_be_bytes());
                l.data.extend(self.timers.get(T::Lsa((scope, *k))).unwrap_or(0).to_be_bytes());
                l.data.push(if x.own { OWN } else { 0 } | if x.new { NEW } else { 0 });
                l.data.extend(&x.data[..]);
            }
            if !l.data.is_empty() {
                to.put("lsas", &l)?;
            }
        }
        to.put("timers", &self.timers.iter().filter(|(t, _)| !matches!(t, T::Lsa(_))).collect::<Vec<_>>())?;
        // During a restart they are those of our predecessor.
        if !self.routes.force {
            let all = self.batch(|_, _| true);
            for ops in all.ops().chunks(ROUTES) {
                let mut routes = RouteBatch::new(self.vrf);
                for o in ops {
                    if let Some(a) = o.attrs {
                        let h = routes.attrs(all.all_attrs()[a.index()].clone());
                        routes.add(o.prefix, h);
                    }
                }
                to.put("routes", &Installed { since: ops.iter().map(|o| self.routes.table[&o.prefix].since.0).collect(), routes })?;
            }
        }
        Ok(())
    }
}

/// What the successor knows from others, or finds out itself.
pub struct Around {
    pub links: BTreeMap<u32, InterfaceInfo>,
    pub auto_rid: u32,
    /// Routes of other protocols, as they came.
    pub redist: Vec<RedistributedRoute>,
    pub now: Ms,
    pub wall: i64,
    pub seed: u64,
}

/// An engine of the old process, as far as it has been read.
pub struct Import {
    pub head: Head,
    state: Option<State>,
    dbs: BTreeMap<Scope, Vec<(LsaKey, Lsa)>>,
    timers: Vec<(T, Ms)>,
    routes: HashMap<Prefix, (RouteAttrs, Ms)>,
}

impl Import {
    pub fn new(r: &Record) -> io::Result<Import> {
        Ok(Import { head: r.get()?, state: None, dbs: BTreeMap::new(), timers: vec![], routes: HashMap::new() })
    }

    /// False if this record is not about an engine.
    pub fn read(&mut self, r: &Record) -> io::Result<bool> {
        match r.kind() {
            "state" => self.state = Some(r.get()?),
            "lsas" => self.lsas(r.get()?)?,
            "timers" => self.timers.extend(r.get::<Vec<(T, Ms)>>()?),
            "routes" => {
                let i: Installed = r.get()?;
                let one = |(o, t): (&rib_api::RouteOp, Ms)| Some((o.prefix, (i.routes.all_attrs()[o.attrs?.index()].clone(), t)));
                self.routes.extend(i.routes.ops().iter().zip(i.since).filter_map(one));
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn lsas(&mut self, l: Lsas) -> io::Result<()> {
        let db = self.dbs.entry(l.scope).or_default();
        let mut b = &l.data[..];
        while !b.is_empty() {
            let lsa = b.get(MARK..).filter(|x| x.len() >= HDR).and_then(|x| x.get(..Hdr(x).len())).filter(|x| valid(x)).ok_or_else(|| invalid("an LSA with errors"))?;
            let (since, due, flags): Mark = (be64(b), be64(&b[8..]), b[16]);
            let k = Hdr(lsa).key(self.head.v3);
            if due != 0 {
                self.timers.push((T::Lsa((l.scope, k)), due));
            }
            db.push((k, Lsa { data: lsa.into(), since, own: flags & OWN != 0, new: flags & NEW != 0 }));
            b = &b[MARK + lsa.len()..];
        }
        Ok(())
    }

    /// The engine goes on where the other one has stopped. What it wants to have done is only
    /// what is different by now, and the BFD sessions.
    pub fn engine(self, conf: Conf, a: Around) -> io::Result<Engine> {
        let Import { head, state, mut dbs, timers, routes } = self;
        let state = state.ok_or_else(|| invalid("without its state"))?;
        if conf.router_id.is_some_and(|r| r != state.rid) || head.v3 != conf.v3 {
            return Err(invalid("the configuration is not the same"));
        }
        let mut e = Engine::new(head.v3, VrfId(head.vrf_id), a.now, a.wall, a.seed);
        e.take_state(state);
        (e.conf, e.links, e.crypt_seq) = (conf, a.links, head.crypt_seq);
        let mut db = |s| Db(dbs.remove(&s).unwrap_or_default().into_iter().collect());
        e.as_db = db(Scope::As);
        for (id, x) in &mut e.areas {
            (x.conf, x.db, x.topology) = (e.conf.area(*id), db(Scope::Area(*id)), true);
        }
        for (i, f) in &mut e.ifs {
            f.db = db(Scope::Link(*i));
            f.params = match (f.vlink, f.addr) {
                (Some((area, rid)), _) => e.conf.area(area).vlinks.remove(&rid).unwrap_or_default(),
                (_, IpAddr::V4(a)) => e.conf.if_params(&f.name, Some(a)),
                _ => e.conf.if_params(&f.name, None),
            };
            if f.kind == NetType::Nbma && !e.v3 {
                f.nbrs.values_mut().for_each(|n| n.conf = e.conf.neighbors.get(&n.addr).copied());
            }
        }
        if !dbs.is_empty() {
            return Err(invalid("LSAs of an area or interface that is not there"));
        }
        for i in e.ifs.keys().copied().collect::<Vec<_>>() {
            for n in e.ifs[&i].nbrs.keys().copied().collect::<Vec<_>>() {
                let rxmt = e.ifs[&i].nbrs[&n].rxmt.keys().filter_map(|k| Some((*k, e.lsa(k)?.data.clone()))).collect();
                if let Some(x) = e.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
                    x.rxmt = rxmt;
                }
            }
        }
        e.aged = e.dbs().flat_map(|(s, db)| db.0.iter().filter(|(_, l)| is_max_age(l.hdr().age())).map(move |(k, _)| (s, *k))).collect();
        e.timers = timers.into_iter().collect();
        // Another version may see the configuration in another way: with other neighbors.
        let wanted = e.wanted();
        for f in e.ifs.values().filter(|f| f.vlink.is_none()) {
            if wanted.values().any(|n| (n.ifindex, n.addr) == (f.ifindex, f.addr) && (n.area, n.kind, n.passive) != (f.area, f.kind, f.passive)) {
                return Err(invalid(format!("interface {}: it is used in another way", f.name)));
            }
        }
        // What has changed around it meanwhile.
        e.set_auto_rid(a.auto_rid);
        e.sr_configure();
        e.sync_ifaces();
        e.redistributed(a.redist);
        // This is no calculation of its own, only what the last one has found.
        let (throttle, stats) = (e.throttle.clone(), e.stats.clone());
        let runs: Vec<u32> = e.areas.values().map(|a| a.spf_runs).collect();
        e.run_spf();
        (e.throttle, e.stats) = (throttle, stats);
        e.areas.values_mut().zip(runs).for_each(|(a, n)| a.spf_runs = n);
        e.compare_routes(routes, head.again);
        e.out.extend(e.bfd_sessions());
        Ok(e)
    }
}

fn be64(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0, |n, x| n << 8 | *x as u64)
}

impl Engine {
    /// Of all the routes only those are to be sent that the RIB does not have.
    fn compare_routes(&mut self, mut known: HashMap<Prefix, (RouteAttrs, Ms)>, again: bool) {
        let mut new = RouteBatch::new(self.vrf);
        for o in std::mem::take(&mut self.out) {
            let Out::Routes(b) = o else {
                self.out.push(o);
                continue;
            };
            for (p, a) in b.ops().iter().filter_map(|o| Some((o.prefix, &b.all_attrs()[o.attrs?.index()]))) {
                let old = known.remove(&p).filter(|k| k.0 == *a);
                if let (Some((_, t)), Some(r)) = (&old, self.routes.table.get_mut(&p)) {
                    r.since = crate::spf::Since(*t);
                }
                if old.is_none() || again {
                    let h = new.attrs(a.clone());
                    new.add(p, h);
                }
            }
        }
        known.keys().for_each(|p| new.withdraw(*p));
        if !new.is_empty() {
            self.out.push(Out::Routes(new));
        }
    }
}
