//! Handing everything over to another process of the RIB, so that nobody notices: neither the
//! kernel, nor clients, nor other routers. See [`module_api::handover`].
//!
//! The other one starts beside this one ([`Options::successor`]) and gets the configuration,
//! but only [waits](Server::wait_for_go). What it gets from here is everything that the
//! configuration does not say: what is in the kernel, what the clients want and what they know,
//! and the sockets, among them those of the clients ([`ipc::Front`]) and the one that listens to
//! the kernel. So no event is lost, and none comes twice. It writes nothing of that again. What
//! it would do in another way shows as a difference when it goes on, and only that is written.
//!
//! Many structures are written as they are. They say so where they are defined: their fields may
//! be added, with a default, but not renamed, and their meaning stays. For enums that goes for
//! the variants.

use super::*;
use crate::rib::handover::{invalid, put_all};
use module_api::handover::{bytes, maybe_time, time, In, Out};
use rib_api::ipc::{Connection, Front};
use std::sync::PoisonError;

/// How long to wait until nothing is under way, while clients are served.
const PREPARE: Duration = Duration::from_secs(10);
/// And again when they are not any more. The rest is done by then, unless something new happens.
const SETTLE: Duration = Duration::from_secs(5);
/// How much of what waits for a client goes into one record.
const PIECE: usize = 1 << 26;

/// Those who serve clients in other processes, and the connections of the process before.
#[derive(Default)]
pub(super) struct Fronts {
    by: Vec<Front>,
    inherited: Vec<Connection>,
}

/// Somebody wants to take over.
pub(super) struct Leave {
    pub end: Instant,
    /// Where to write everything. `None`: this only asks whether that is possible.
    pub to: Option<Out>,
    /// Gets the numbers of all clients, or why it is not possible.
    pub tell: Sender<Result<Vec<u64>, String>>,
}

#[derive(Serialize, Deserialize)]
struct General {
    next_client: u64,
    pool: LabelPool,
    written: (u64, u64, u64),
    label_room: u32,
    #[serde(default)]
    no_mpls: bool,
    /// What the kernel can do.
    kernel: Caps,
    /// As it is now. It follows the system, so ours may be older.
    configuration: String,
    /// Whether routes of others have to be looked at.
    foreign_audit: bool,
    /// Whether the packet filters are to be worked out again.
    #[serde(default)]
    filters_dirty: bool,
    #[serde(with = "time")]
    loaded: Instant,
    #[serde(with = "maybe_time")]
    all_loaded: Option<Instant>,
    #[serde(with = "time")]
    open: Instant,
    /// Text of the packet filters as last written.
    filters: String,
    mlag_filters: String,
}

#[derive(Serialize, Deserialize)]
struct ClientRecord {
    id: u64,
    proto: Proto,
    sub: Subscription,
    tracked: HashSet<(u32, IpAddr, u32)>,
    #[serde(with = "time")]
    since: Instant,
    changes: u64,
}

#[derive(Serialize, Deserialize)]
struct HoldRecord {
    proto: Proto,
    #[serde(with = "time")]
    until: Instant,
    resumed: bool,
}

#[derive(Serialize, Deserialize)]
struct ConnectionRecord {
    purpose: Option<u8>,
    proto: Option<Proto>,
    client: Option<u64>,
    held: bool,
    /// What it has said and has not been looked at.
    #[serde(with = "bytes")]
    input: Vec<u8>,
}

/// What still has to be sent to the last connection.
#[derive(Serialize, Deserialize)]
struct Output(#[serde(with = "bytes")] Vec<u8>);

/// Points of time in maps, for `#[serde(with = "times")]`.
pub mod times {
    use super::*;
    use module_api::handover::time::{from_duration, to_duration};
    use serde::{Deserializer, Serializer};

    pub trait Timed: Copy {
        type Rest: Serialize + serde::de::DeserializeOwned;
        fn split(self) -> (Instant, Self::Rest);
        fn join(t: Instant, r: Self::Rest) -> Self;
    }
    impl Timed for Instant {
        type Rest = ();
        fn split(self) -> (Instant, ()) {
            (self, ())
        }
        fn join(t: Instant, _: ()) -> Instant {
            t
        }
    }
    impl Timed for (Instant, u32) {
        type Rest = u32;
        fn split(self) -> (Instant, u32) {
            self
        }
        fn join(t: Instant, r: u32) -> Self {
            (t, r)
        }
    }

    pub fn serialize<S: Serializer, K: Serialize, V: Timed>(m: &BTreeMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.iter().map(|(k, v)| {
            let (t, rest) = v.split();
            (k, to_duration(t).as_nanos() as u64, rest)
        }))
    }
    pub fn deserialize<'a, D: Deserializer<'a>, K: Deserialize<'a> + Ord, V: Timed>(d: D) -> Result<BTreeMap<K, V>, D::Error> {
        let v = Vec::<(K, u64, V::Rest)>::deserialize(d)?;
        Ok(v.into_iter().map(|(k, t, rest)| (k, V::join(from_duration(Duration::from_nanos(t)), rest))).collect())
    }
}

// ---- from other threads ----

impl Handle {
    fn fronts(&self) -> std::sync::MutexGuard<'_, Fronts> {
        self.fronts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// See [`RibService::served`].
    pub(super) fn serve(&self, by: Front) -> Vec<Connection> {
        let mut f = self.fronts();
        f.by.push(by);
        std::mem::take(&mut f.inherited)
    }

    fn leave(&self, wait: Duration, to: Option<Out>) -> Receiver<Result<Vec<u64>, String>> {
        let (tell, told) = channel();
        let _ = self.send(Cmd::Leave(Leave { end: now() + wait, to, tell }));
        told
    }

    /// Stop, and write down everything for a successor. Whatever comes of it,
    /// [`Handle::resume`] or [`Handle::release`] has to follow.
    pub fn export(&self, out: &mut Out) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        let gone = || RibClosed.to_string();
        // As long as clients are served, it does not matter how long this takes.
        self.leave(PREPARE, None).recv().map_err(|_| gone())??;
        let fronts = self.fronts().by.clone();
        fronts.iter().for_each(|f| f.freeze());
        let (to, pieces) = out.detached();
        let told = self.leave(SETTLE, Some(to));
        let written = out.pass_on(pieces);
        let mut clients = told.recv().map_err(|_| gone())??;
        written.map_err(e)?;
        // The RIB says nothing more.
        for f in fronts {
            for c in f.connections().map_err(e)? {
                clients.retain(|n| Some(*n) != c.client);
                let r = ConnectionRecord { purpose: c.purpose, proto: c.proto, client: c.client, held: c.held, input: c.input };
                out.put_with("connection", &r, &[c.stream.as_fd()]).map_err(e)?;
                c.output.chunks(PIECE).try_for_each(|b| out.put("output", &Output(b.into()))).map_err(e)?;
            }
        }
        if clients.is_empty() { Ok(()) } else { Err("it has clients in its own process, which cannot come along".into()) }
    }

    /// There is no successor after all.
    pub fn resume(&self) {
        let _ = self.send(Cmd::Resume);
        for f in self.fronts().by.clone() {
            if let Err(e) = f.resume() {
                crate::log!("clients cannot be served any more: {e}");
            }
        }
    }

    /// The successor has everything. End without touching anything.
    pub fn release(&self) {
        self.ask(Cmd::Release);
    }

    /// Take over what [`Handle::export`] writes. This is all that can fail.
    pub fn adopt(&self, input: &mut In) -> Result<(), String> {
        let (tell, told) = channel();
        let _ = self.send(Cmd::Adopt(input.take(), tell));
        let (back, connections) = told.recv().map_err(|_| RibClosed.to_string())?;
        *input = back;
        self.fronts().inherited = connections?;
        Ok(())
    }

    /// Begin with the work.
    pub fn go(&self) {
        self.ask(Cmd::Go);
    }

    fn ask(&self, c: fn(Sender<()>) -> Cmd) {
        let (tell, told) = channel();
        if self.send(c(tell)).is_ok() {
            let _ = told.recv();
        }
    }
}

// ---- the old process ----

impl Server {
    /// Why this is not a moment to stop.
    fn unfinished(&self, export: bool) -> Option<&'static str> {
        let moving = |i: &IfState| !i.missing.is_empty() || i.gone.is_some() || i.lowered.is_some();
        match () {
            _ if self.rules.open.is_none() => Some("its configuration has not reached the kernel yet"),
            _ if self.restart.is_some() || self.sweep_at.is_some() || self.rules.has_old() => Some("the kernel still has routes or filters of a process before, whose protocols are not complete again"),
            _ if self.resync_at.is_some() => Some("it has to compare everything with the kernel"),
            _ if self.net_dirty || self.ifs.values().any(moving) || !self.vrf_gone.is_empty() || self.rib.is_dying() => Some("interfaces are changing"),
            // Further changes of the rules are for the successor, or there would be no end of them.
            _ if export && (self.filters.pending() || self.mlag_filters_pending()) => Some("packet filters are being written"),
            _ if self.objects_left || self.uses_objects() != self.rib.caps().objects => Some("all routes are being written in another way"),
            _ if self.tuning.next().is_some() => Some("route maps are about to change"),
            _ if export && (self.in_flight > 0 || !self.rib.is_written()) => Some("routes are being written"),
            _ => None,
        }
    }

    /// Whether only what is on its way to the kernel may still go there.
    pub(super) fn is_leaving(&self) -> bool {
        self.leave.as_ref().is_some_and(|l| l.to.is_some()) && !self.rib.is_dying()
    }

    /// To be called when everything that has come is dealt with. False: the successor has it all.
    pub(super) fn try_leave(&mut self) -> bool {
        // It does not have to wait for the timer. Nobody can say when that would be over.
        if let Some((_, f)) = self.tuning.take() {
            self.use_routing_filters(f);
        }
        loop {
            // Each change of the rules leads to this as well.
            if self.net_dirty {
                self.settle_net();
            }
            // Also about what a command has read of the kernel's events: the successor does not get
            // them any more.
            self.settle_rib();
            let Some(l) = &self.leave else { return true };
            let export = l.to.is_some();
            let busy = || (l.end <= now()).then_some("its clients do not stop");
            if let Some(why) = self.unfinished(export).or_else(busy) {
                // A restart may take minutes to its end.
                if l.end <= now() || self.restart.is_some() || self.rules.has_old() {
                    self.leave.take().into_iter().for_each(|l| drop(l.tell.send(Err(why.into()))));
                    self.resume_ra();
                }
                // What has only come up here. Nothing else would wake us for it.
                self.feed();
                return true;
            }
            if export && self.ra.is_running() {
                self.freeze_ra();
                continue;
            }
            // As long as clients are served, there is no end of that.
            if !export {
                break;
            }
            match self.rx.try_recv() {
                Ok(c) => self.handle(c),
                Err(_) => break,
            }
            if self.stopping.is_some() {
                return true;
            }
        }
        let Some(Leave { to, tell, .. }) = self.leave.take() else { return true };
        let clients = self.clients.keys().copied().collect();
        let Some(mut to) = to else {
            let _ = tell.send(Ok(clients));
            return true;
        };
        let r = self.export(&mut to).and_then(|()| to.flush()).map_err(|e| e.to_string());
        drop(to);
        let done = r.is_ok();
        let _ = tell.send(r.map(|()| clients));
        let go_on = !done || self.rest();
        if go_on {
            self.resume_ra();
        }
        go_on
    }

    /// Until it is known what becomes of the successor. False: it goes on.
    fn rest(&mut self) -> bool {
        let mut later = vec![];
        loop {
            match self.rx.recv() {
                Ok(Cmd::Resume) => {
                    later.into_iter().for_each(|c| self.handle(c));
                    return true;
                }
                Ok(Cmd::Release(tell)) => {
                    // It may switch something in the kernel at its end.
                    self.dp_tx = None;
                    if let Some(t) = self.dp_thread.take() {
                        let _ = t.join();
                    }
                    let _ = tell.send(());
                    return false;
                }
                Ok(c @ Cmd::Stop(_)) => {
                    self.handle(c);
                    return true;
                }
                Ok(c) => later.push(c),
                Err(_) => return false,
            }
        }
    }

    fn export(&self, out: &mut Out) -> io::Result<()> {
        let (Some(loaded), Some(open)) = (self.rules.loaded, self.rules.open) else { return Err(invalid("without a configuration")) };
        out.put_with("sockets", &(), &[self.mon.as_fd(), self.dp_fd.as_fd()])?;
        out.put("general", &General {
            next_client: self.handle.next_client.load(Ordering::Relaxed), pool: self.pool.clone(), written: self.written, label_room: self.label_room, no_mpls: self.no_mpls, kernel: self.kernel,
            configuration: self.conf.render(),
            foreign_audit: self.foreign_audit_at.is_some(), filters_dirty: self.filters_dirty, loaded, all_loaded: self.rules.all_loaded, open,
            filters: self.filters.last().into(), mlag_filters: self.mlag.filters.last().into(),
        })?;
        put_all(out, "links", self.net.links.values())?;
        put_all(out, "addresses", &self.net.addrs)?;
        put_all(out, "interfaces", &self.ifs)?;
        put_all(out, "speeds", &self.speeds)?;
        put_all(out, "flaps", &self.flaps)?;
        put_all(out, "told interfaces", self.sent_ifs.values())?;
        put_all(out, "told vrfs", self.sent_vrfs.values())?;
        put_all(out, "connected", &self.connected)?;
        put_all(out, "foreign", &self.foreign)?;
        put_all(out, "foreign next hops", self.foreign_nh.values())?;
        put_all(out, "clients", self.clients.iter().map(|(id, c)| ClientRecord {
            id: *id, proto: c.proto, sub: c.sub.clone(), tracked: c.tracked.clone(), since: c.since, changes: c.changes,
        }))?;
        put_all(out, "holds", self.holds.iter().map(|(p, h)| HoldRecord { proto: *p, until: h.until, resumed: h.resumed }))?;
        let o = &self.own;
        put_all(out, "set fecs", o.fecs.all())?;
        put_all(out, "set policies", o.policies.all())?;
        put_all(out, "set protodown", o.protodown.all())?;
        put_all(out, "set flood", o.flood.all())?;
        put_all(out, "set macs", o.macs.all())?;
        put_all(out, "set segment endpoints", o.es_vteps.all())?;
        put_all(out, "set forwarders", o.es_df.all())?;
        put_all(out, "set sids", o.sids.all())?;
        put_all(out, "set flows", o.flows.all())?;
        put_all(out, "set advertise", o.adv.all())?;
        put_all(out, "set mlag", o.mlag.all())?;
        out.put("held down", &(&self.held_down, &self.held_members))?;
        out.put("lsps", &self.lsps)?;
        out.put("statics", &self.statics)?;
        out.put("evpn", &self.evpn)?;
        out.put("mlag", &self.mlag)?;
        out.put("srv6", &self.srv6)?;
        out.put("pbr", &self.pbr)?;
        self.ra.export(out)?;
        self.rib.export(out)
    }

    // ---- the new one ----

    /// Take the configuration, and later everything else, until it is time to begin. False: it
    /// never is.
    pub(super) fn wait_for_go(&mut self) -> bool {
        let mut later = vec![];
        while let Ok(c) = self.rx.recv() {
            match c {
                Cmd::Configure(filters, lines, tell) => {
                    if let Some(f) = filters {
                        self.routing = *f;
                    }
                    let _ = tell.send(lines.iter().map(|l| self.configure(l).map(|()| String::new())).collect());
                }
                Cmd::Filters(f) => self.routing = *f,
                Cmd::Cli(line, tell) => {
                    let _ = tell.send(self.command(&line));
                }
                // The old one has written the rules.
                Cmd::Loaded(_, tell) => {
                    let _ = tell.map(|t| t.send(()));
                }
                Cmd::Adopt(mut from, tell) => {
                    let r = self.take_over(&mut from).map_err(|e| e.to_string());
                    let _ = tell.send((from, r));
                }
                // The sessions must not be without anybody who wants them.
                Cmd::Bfd(b) => self.set_bfd(b),
                Cmd::Go(tell) => {
                    self.waiting = false;
                    self.net_dirty = true;
                    self.resume_ra();
                    let _ = tell.send(());
                    later.into_iter().for_each(|c| self.handle(c));
                    return true;
                }
                Cmd::Stop(_) | Cmd::Release(_) => return false,
                c => later.push(c),
            }
        }
        false
    }

    fn take_over(&mut self, from: &mut In) -> io::Result<Vec<Connection>> {
        fn all<K: Ord + Clone + serde::de::DeserializeOwned, V: Clone + PartialEq + serde::de::DeserializeOwned>(o: &mut Owned<K, V>, r: &module_api::handover::Record) -> io::Result<()> {
            o.adopt(r.get()?);
            Ok(())
        }
        let mut connections: Vec<Connection> = vec![];
        (self.net, self.ifs) = Default::default();
        let (mut sockets, mut general, mut statics) = (None, None, None);
        while let Some(mut r) = from.next()? {
            if self.rib.adopt(&r)? || self.ra.adopt(&mut r)? {
                continue;
            }
            let own = &mut self.own;
            match r.kind() {
                "sockets" => sockets = <[_; 2]>::try_from(std::mem::take(&mut r.fds)).ok(),
                "general" => general = Some(r.get::<General>()?),
                "links" => self.net.links.extend(r.get::<Vec<Link>>()?.into_iter().map(|l| (l.index, l))),
                "addresses" => self.net.addrs.extend(r.get::<Vec<(u32, Vec<Addr>)>>()?),
                "interfaces" => self.ifs.extend(r.get::<Vec<(String, IfState)>>()?),
                "flaps" => self.flaps.extend(r.get::<Vec<(u32, Flaps)>>()?),
                "speeds" => self.speeds.extend(r.get::<Vec<(u32, Option<u32>)>>()?),
                "told interfaces" => self.sent_ifs.extend(r.get::<Vec<InterfaceInfo>>()?.into_iter().map(|i| (i.ifindex, i))),
                "told vrfs" => self.sent_vrfs.extend(r.get::<Vec<VrfInfo>>()?.into_iter().map(|v| (v.id.0, v))),
                "connected" => self.connected.extend(r.get::<Vec<(u32, Prefix, u32)>>()?),
                "foreign" => self.foreign.extend(r.get::<Vec<((u32, Prefix, u32), u8)>>()?),
                "foreign next hops" => self.foreign_nh.extend(r.get::<Vec<KNexthop>>()?.into_iter().map(|n| (n.id, n))),
                "clients" => for c in r.get::<Vec<ClientRecord>>()? {
                    // Its connection is there a moment after we begin.
                    let (tx, rx) = channel();
                    self.early.insert(c.id, rx);
                    let sink = Box::new(move |e| drop(tx.send(e)));
                    self.clients.insert(c.id, ClientState { proto: c.proto, sink, sub: c.sub, tracked: c.tracked, since: c.since, changes: c.changes });
                },
                "holds" => self.holds.extend(r.get::<Vec<HoldRecord>>()?.into_iter().map(|h| (h.proto, Hold { until: h.until, resumed: h.resumed }))),
                "set fecs" => all(&mut own.fecs, &r)?,
                "set policies" => all(&mut own.policies, &r)?,
                "set protodown" => all(&mut own.protodown, &r)?,
                "set flood" => all(&mut own.flood, &r)?,
                "set macs" => all(&mut own.macs, &r)?,
                "set segment endpoints" => all(&mut own.es_vteps, &r)?,
                "set forwarders" => all(&mut own.es_df, &r)?,
                "set sids" => all(&mut own.sids, &r)?,
                "set flows" => all(&mut own.flows, &r)?,
                "set advertise" => all(&mut own.adv, &r)?,
                "set mlag" => all(&mut own.mlag, &r)?,
                "held down" => (self.held_down, self.held_members) = r.get()?,
                "lsps" => self.lsps = r.get()?,
                "statics" => statics = Some(r.get()?),
                "evpn" => {
                    self.evpn = r.get()?;
                    self.evpn.adopted();
                }
                "mlag" => {
                    let mut m: mlag::Mlag = r.get()?;
                    std::mem::swap(&mut m.filters, &mut self.mlag.filters);
                    self.mlag = m;
                }
                "srv6" => self.srv6 = r.get()?,
                "pbr" => self.pbr = r.get()?,
                "connection" => {
                    let c: ConnectionRecord = r.get()?;
                    connections.push(Connection { stream: r.fd()?.into(), purpose: c.purpose, proto: c.proto, client: c.client, held: c.held, input: c.input, output: vec![] });
                }
                "output" => connections.last_mut().ok_or_else(|| invalid("output for nobody"))?.output.extend(r.get::<Output>()?.0),
                _ => r.unknown()?,
            }
        }
        let (Some([mon, dp]), Some(g), Some(statics)) = (sockets, general, statics) else { return Err(invalid("something is missing")) };
        if !connections.iter().filter_map(|c| c.client).all(|c| self.clients.contains_key(&c)) {
            return Err(invalid("a connection of an unknown client"));
        }
        if self.conf.render() != g.configuration {
            self.conf = Config::default();
            let ifs = std::mem::take(&mut self.ifs);
            let mut s = Sections::default();
            for l in g.configuration.lines().filter_map(|l| s.command(l)) {
                self.configure(&l).map_err(|e| invalid(&format!("configuration: {l}: {e}")))?;
            }
            self.ifs = ifs;
        }
        self.rib.adopted()?;
        self.old_range = 1 - self.rib.range();
        self.rib.adopt_maps(self.route_maps());
        self.update_redistribution();
        self.mon = NlSock::from_fd(mon)?;
        self.start_dplane(NlSock::from_fd(dp)?)?;
        self.handle.next_client.fetch_max(g.next_client, Ordering::Relaxed);
        (self.pool, self.written, self.label_room, self.no_mpls, self.kernel) = (g.pool, g.written, g.label_room, g.no_mpls, g.kernel);
        self.foreign_audit_at = g.foreign_audit.then(now);
        (self.rules.loaded, self.rules.all_loaded, self.rules.open, self.rules.asked) = (Some(g.loaded), g.all_loaded, Some(g.open), true);
        self.filters.adopt(g.filters);
        self.mlag.filters.adopt(g.mlag_filters);
        self.filters_dirty = g.filters_dirty;
        self.adopt_statics(statics);
        Ok(connections)
    }

    /// The connection of a client that has been taken over is served now.
    pub(super) fn attach(&mut self, id: u64, mut sink: EventSink) {
        self.early.remove(&id).iter().flat_map(|e| e.try_iter()).for_each(&mut sink);
        match self.clients.get_mut(&id) {
            Some(c) => c.sink = sink,
            None => sink(RibEvent::Closed),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/router/value.rs"]
#[allow(dead_code)]
mod value;

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything that the first version that could do this has written is understood, and
    /// nothing of it is lost. `ZEBRA_TEST_RECORD=1` lets the test
    /// `nobody_is_told_anything_again` print this file, but it is not to be changed.
    #[test]
    fn records_of_the_first_version() {
        let s = NlSock::open(&[], 1 << 16).unwrap();
        let first = value::Written::from_text(include_str!("handover.json"), s.as_fd());
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let waker = Arc::new(Wake::new().unwrap());
        let h = Handle { tx, waker: waker.clone(), next_client: Default::default(), fronts: Default::default() };
        let mut new = Server::new(Options { wait: true, successor: true, ..Default::default() }, h, rx, waker).unwrap();
        new.take_over(&mut first.read(false)).unwrap();
        let (again, r) = value::Written::new(|out| new.export(out).map_err(|e| e.to_string()));
        r.unwrap();
        let d = first.missing(&again);
        assert!(d.is_empty(), "{d:#?}");
    }

    fn ip(a: &str) -> String {
        let o = std::process::Command::new("ip").args(a.split_whitespace()).output().unwrap();
        assert!(o.status.success(), "ip {a}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    /// What `run` does, for some time.
    fn turns(s: &mut Server, d: Duration) {
        let end = now() + d;
        while now() < end {
            s.settle_net();
            while let Ok(c) = s.rx.try_recv() {
                s.handle(c);
            }
            s.settle();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn server(opt: Options) -> (Server, Handle) {
        let (tx, rx) = std::sync::mpsc::sync_channel(100);
        let waker = Arc::new(Wake::new().unwrap());
        let h = Handle { tx, waker: waker.clone(), next_client: Default::default(), fronts: Default::default() };
        (Server::new(opt, h.clone(), rx, waker).unwrap(), h)
    }

    /// Somebody deletes one of our routes when all is ready for the successor, and a command is the
    /// first to see it.
    #[test]
    fn what_a_command_has_read() {
        if nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).is_err() {
            eprintln!("skipped: not root");
            return;
        }
        for c in ["link set lo up", "link add a0 type veth peer a1", "addr add 10.0.1.1/24 dev a0", "link set a0 up", "link set a1 up"] {
            ip(c);
        }
        let (mut s, h) = server(Options::default());
        turns(&mut s, Duration::from_millis(400));
        let c = h.connect(Proto::Bgp, Box::new(|_| {})).unwrap();
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway("10.0.1.2".parse().unwrap()), 20));
        b.add("1.2.3.0/24".parse().unwrap(), a);
        c.submit(b).unwrap();
        let there = || ip("route show proto bgp").contains("1.2.3.0/24");
        let within = |s: &mut Server, done: &dyn Fn(&Server) -> bool| (0..100).any(|_| {
            turns(s, Duration::from_millis(100));
            done(s)
        });
        assert!(within(&mut s, &|s| there() && s.unfinished(true).is_none()), "{:?}", s.unfinished(true));
        let (tell, told) = channel();
        let (w, r) = value::Written::new(|out| {
            let (to, pieces) = out.detached();
            s.leave = Some(Leave { end: now() + SETTLE, to: Some(to), tell });
            ip("route del 1.2.3.0/24 proto bgp");
            let (answer, _answer) = channel();
            h.send(Cmd::Cli("show running-config".into(), answer)).unwrap();
            std::thread::scope(|sc| {
                let h = &h;
                sc.spawn(move || {
                    out.pass_on(pieces).unwrap();
                    told.recv().unwrap().unwrap();
                    h.release();
                });
                while s.try_leave() {
                    turns(&mut s, Duration::from_millis(10));
                }
            });
            Ok(())
        });
        r.unwrap();
        assert!(s.touched.is_empty());
        let (mut new, _h) = server(Options { wait: true, successor: true, ..Default::default() });
        new.take_over(&mut w.read(false)).unwrap();
        drop(s);
        new.waiting = false;
        assert!(within(&mut new, &|_| there()), "the route is missing");
    }

    /// What only comes up while it is about to leave goes to the kernel at once, whose answer wakes
    /// it. Nothing else would, and the clients would wait to the end.
    #[test]
    fn what_comes_up_when_it_leaves() {
        if nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).is_err() {
            eprintln!("skipped: not root");
            return;
        }
        for c in ["link set lo up", "link add a0 type veth peer a1", "link add b0 type veth peer b1", "addr add 10.0.1.1/24 dev a0", "addr add 10.0.2.1/24 dev b0", "link set a0 up", "link set a1 up", "link set b1 up"] {
            ip(c);
        }
        let (mut s, h) = server(Options::default());
        turns(&mut s, Duration::from_millis(400));
        let c = h.connect(Proto::Bgp, Box::new(|_| {})).unwrap();
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let hop = |a: &str| NextHopGroup::gateway(a.parse().unwrap()).nexthops()[0].clone();
        let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![hop("10.0.1.2"), hop("10.0.2.2")], false), 20));
        b.add("1.2.3.0/24".parse().unwrap(), a);
        c.submit(b).unwrap();
        let there = |what: &str| ip("route show proto bgp").contains(what);
        assert!((0..100).any(|_| {
            turns(&mut s, Duration::from_millis(100));
            there("10.0.1.2") && s.unfinished(true).is_none()
        }));
        assert!(!there("10.0.2.2"));
        let (tell, _told) = channel();
        let (_, r) = value::Written::new(|out| {
            s.leave = Some(Leave { end: now() + SETTLE, to: Some(out.detached().0), tell });
            ip("link set b0 up");
            s.net_dirty = true;
            assert!(s.try_leave() && s.in_flight > 0);
            Ok(())
        });
        r.unwrap();
        s.leave = None;
        assert!((0..100).any(|_| {
            turns(&mut s, Duration::from_millis(100));
            there("10.0.2.2")
        }));
    }
}
