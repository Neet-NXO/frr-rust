//! Static routes, with BFD for their gateways, and routes imported from other tables.

use super::*;
use bfd_api::{Bfd, BfdClient, BfdEvent, SessionKey, SessionParams, SessionState};

/// VRF, prefix, and distance with metric.
pub(super) type StaticKey = (u32, Prefix, u32);

/// How long a route stays when BFD starts anew, so that the session can come up again.
const BFD_HOLD: Duration = Duration::from_secs(5);

// Another process can get it as it is: see `server::handover`.
#[derive(Serialize, Deserialize)]
struct Session {
    params: SessionParams,
    state: SessionState,
    /// The gateway may be used.
    usable: bool,
    /// When to stop using it, unless the session comes up.
    #[serde(default, with = "maybe_time")]
    until: Option<Instant>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Watched {
    #[serde(skip)]
    client: Option<Box<dyn BfdClient>>,
    sessions: BTreeMap<SessionKey, Session>,
}

impl Watched {
    pub fn next(&self) -> Option<Instant> {
        self.sessions.values().filter_map(|s| s.until).min()
    }

    /// Ask for all of them, when the service does not know us yet.
    fn register(&self) {
        let Some(c) = &self.client else { return };
        for (k, s) in &self.sessions {
            let _ = c.register(*k, s.params.clone());
        }
    }
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Statics {
    pub routes: BTreeMap<StaticKey, RouteAttrs>,
    pub bfd: Watched,
    /// Routes from other tables, by prefix, and whether they are for multicast only.
    imported: BTreeMap<(bool, Prefix), RouteAttrs>,
    /// Are there such for multicast, for IPv4 and IPv6?
    pub multicast: [bool; 2],
    pub import: bool,
}

/// One next hop of a static route, before it is known which weight it gets.
struct Leg {
    nh: NextHop,
    weight: u16,
}

impl Server {
    /// The VRF of that name, if it exists.
    pub(super) fn vrf_named(&self, n: &str) -> Option<u32> {
        if n == "default" { Some(0) } else { self.net.by_name(n).filter(|l| l.is_vrf()).map(|l| l.index) }
    }

    /// Where the routes of a table are kept; if it belongs to no VRF, for itself.
    fn table(&mut self, table: u32) -> u32 {
        self.vrf_of_table(table).unwrap_or_else(|| {
            let v = rib::INTERNAL | table;
            self.rib.add_vrf(v, table);
            v
        })
    }

    pub(super) fn sync_statics(&mut self) {
        let mut legs: BTreeMap<StaticKey, (Vec<Leg>, &StaticRoute)> = BTreeMap::new();
        let mut sessions: BTreeMap<SessionKey, SessionParams> = BTreeMap::new();
        let conf = std::mem::take(&mut self.conf.statics);
        for s in &conf {
            let Some(mut v) = self.vrf_named(&s.vrf) else { continue };
            let mut n = if s.blackhole { NextHop::blackhole() } else { NextHop::interface(0) };
            n.gateway = s.gateway;
            n.encap = s.encap;
            n.color = s.color;
            n.onlink = s.onlink;
            n.reject = s.reject;
            if let Some(i) = &s.ifname {
                match self.net.by_name(i) {
                    Some(l) => n.ifindex = l.index,
                    None => continue,
                }
            }
            match s.nexthop_vrf.as_ref().map(|n| self.vrf_named(n)) {
                Some(None) => continue,
                Some(Some(v)) => n.vrf = Some(VrfId(v)),
                None => {}
            }
            if let Some(t) = s.table {
                n.vrf = n.vrf.or(Some(VrfId(v)));
                v = self.table(t);
            }
            if let (Some(b), Some(gw)) = (&s.bfd, s.gateway) {
                let Some(k) = self.session(n.vrf.map_or(v, |v| v.0), gw, n.ifindex, b) else { continue };
                let p = SessionParams { profile: b.profile.clone(), min_ttl: b.multihop.then_some(1), ..Default::default() };
                sessions.insert(k, p);
                if !self.statics.bfd.sessions.get(&k).is_some_and(|s| s.usable) {
                    continue;
                }
            }
            if let Some(src) = s.from {
                n.vrf = n.vrf.or(Some(VrfId(v)));
                match self.rib.source_table(v, src) {
                    Some(id) => v = id,
                    None => continue,
                }
            }
            let e = legs.entry((v, s.prefix, rib::static_sub(s.distance, s.metric))).or_insert_with(|| (vec![], s));
            e.0.push(Leg { nh: n, weight: s.weight.max(1) });
        }
        let new: BTreeMap<StaticKey, RouteAttrs> = legs.into_iter().map(|(k, (l, s))| {
            // The kernel has room for less than the configuration.
            let max = l.iter().map(|l| l.weight as u32).max().unwrap_or(1);
            let scaled = |w: u16| if max <= 255 { w as u8 } else { (w as u32 * 255 / max).max(1) as u8 };
            let nhs = l.into_iter().map(|l| NextHop { weight: scaled(l.weight), ..l.nh }).collect();
            (k, RouteAttrs { tag: s.tag, ..RouteAttrs::new(NextHopGroup::new(nhs, true), s.distance).metric(s.metric) })
        }).collect();
        self.conf.statics = conf;
        self.sync_sessions(sessions);

        for k in self.statics.routes.keys().filter(|k| !new.contains_key(k)) {
            self.rib.set(k.0, k.1, Proto::Static, Err(k.2));
        }
        let mut changed = false;
        for (k, a) in new.iter().filter(|(k, a)| self.statics.routes.get(k) != Some(a)) {
            changed = true;
            self.rib.set(k.0, k.1, Proto::Static, Ok(a));
        }
        if changed || new.len() != self.statics.routes.len() {
            self.debug("static", || format!("{} static routes in the RIB", new.len()));
            self.statics.import = true;
        }
        self.statics.routes = new;
    }

    // ---- BFD ----

    /// `None`: no source address for it yet.
    fn session(&self, vrf: u32, gw: IpAddr, ifindex: u32, b: &StaticBfd) -> Option<SessionKey> {
        let local = b.source.or_else(|| self.source_for(vrf, gw, ifindex));
        if b.multihop {
            return Some(SessionKey::multihop(gw, local?, VrfId(vrf)));
        }
        // For IPv4 the kernel can choose; for IPv6 the session needs to know.
        let local = if gw.is_ipv4() { b.source } else { Some(local?) };
        Some(SessionKey { local, ..SessionKey::single_hop(gw, ifindex, VrfId(vrf)) })
    }

    /// Our address on the way to `gw`.
    fn source_for(&self, vrf: u32, gw: IpAddr, ifindex: u32) -> Option<IpAddr> {
        let family = |a: &&Addr| a.cidr.addr.is_ipv6() == gw.is_ipv6();
        let near = self.net.links.values().filter(|l| self.net.vrf_of(l) == vrf && (ifindex == 0 || l.index == ifindex))
            .flat_map(|l| self.net.addrs(l.index)).filter(family).find(|a| a.connected().is_some_and(|p| p.contains(gw)));
        if let Some(a) = near {
            return Some(a.cidr.addr);
        }
        let way = self.rib.reach(vrf, gw).first().map(|n| n.ifindex)?;
        let own = |i: u32| self.net.addrs(i).iter().filter(family).find(|a| !a.cidr.is_link_local6()).map(|a| a.cidr.addr);
        own(way).or_else(|| self.net.links.values().filter(|l| l.loopback() && self.net.vrf_of(l) == vrf).find_map(|l| own(l.index).filter(|a| !a.is_loopback())))
    }

    fn sync_sessions(&mut self, want: BTreeMap<SessionKey, SessionParams>) {
        let b = &mut self.statics.bfd;
        for k in b.sessions.keys().filter(|k| !want.contains_key(k)) {
            b.client.iter().for_each(|c| {
                let _ = c.deregister(k);
            });
        }
        b.sessions.retain(|k, _| want.contains_key(k));
        for (k, params) in want {
            if b.sessions.get(&k).is_some_and(|s| s.params == params) {
                continue;
            }
            b.client.iter().for_each(|c| {
                let _ = c.register(k, params.clone());
            });
            let new = Session { params: params.clone(), state: SessionState::Down, usable: false, until: None };
            b.sessions.entry(k).or_insert(new).params = params;
        }
    }

    /// The BFD service has come or gone.
    pub(super) fn set_bfd(&mut self, s: Option<Arc<dyn Bfd>>) {
        let h = self.handle.clone();
        // Its loss says nothing about the gateways.
        self.statics.bfd.client = s.and_then(|s| s.connect("static", Box::new(move |e| {
                let _ = h.send(Cmd::BfdEvent(e));
            })).ok());
        let b = &mut self.statics.bfd;
        if b.client.is_some() {
            b.sessions.values_mut().for_each(|s| s.until = s.usable.then(|| now() + BFD_HOLD));
        }
        b.register();
    }

    /// The sessions of the process before are there until it ends.
    pub(super) fn adopt_statics(&mut self, mut s: Statics) {
        s.bfd.client = self.statics.bfd.client.take();
        self.statics = s;
        self.statics.bfd.register();
    }

    pub(super) fn on_bfd(&mut self, e: BfdEvent) {
        let Some(s) = self.statics.bfd.sessions.get_mut(&e.key) else { return };
        let known = std::mem::replace(&mut s.state, e.state);
        let first = e.previous == e.state; // It answers a registration.
        match e.state {
            SessionState::Up => (s.usable, s.until) = (true, None),
            // Somebody has switched the session off. The gateway may be well.
            SessionState::AdminDown => {}
            _ if first && known == e.state => {}
            // On again, or new to the service: give it time to come up.
            _ if s.usable && (first || e.previous == SessionState::AdminDown) => s.until = s.until.or(Some(now() + BFD_HOLD)),
            _ if e.previous != SessionState::Up && s.until.is_some() => {}
            _ => (s.usable, s.until) = (false, None),
        }
        let usable = s.usable;
        self.debug("static", || format!("BFD {}: {}, routes {}", e.key, e.state, if usable { "in use" } else { "not in use" }));
        self.net_dirty = true;
    }

    pub(super) fn bfd_timer(&mut self, t: Instant) {
        for s in self.statics.bfd.sessions.values_mut().filter(|s| s.until.is_some_and(|u| u <= t)) {
            (s.usable, s.until) = (false, None);
            self.net_dirty = true;
        }
    }

    pub(super) fn bfd_state(&self, r: &StaticRoute) -> Option<(SessionKey, SessionState)> {
        let vrf = self.vrf_named(r.nexthop_vrf.as_ref().unwrap_or(&r.vrf))?;
        let ifindex = r.ifname.as_ref().map_or(Some(0), |i| self.net.by_name(i).map(|l| l.index))?;
        let k = self.session(vrf, r.gateway?, ifindex, r.bfd.as_ref()?)?;
        self.statics.bfd.sessions.get(&k).map(|s| (k, s.state))
    }

    // ---- other tables ----

    /// `ip import-table`: copy the routes that others have put there.
    pub(super) fn sync_imports(&mut self) {
        self.statics.import = false;
        if self.conf.imports.is_empty() && self.statics.imported.is_empty() {
            return;
        }
        let mut new: BTreeMap<(bool, Prefix), RouteAttrs> = BTreeMap::new();
        for ((v6, table, multicast), i) in self.conf.imports.clone() {
            let known = self.vrf_of_table(table).is_some();
            let vrf = self.table(table);
            if !known {
                self.read_table(vrf, table);
            }
            // The first of several has the lowest metric.
            let mut there: Vec<(Prefix, Proto, u32)> = self.foreign.keys().filter(|k| k.0 == vrf).map(|k| (k.1, Proto::Kernel, k.2)).collect();
            there.extend(self.statics.routes.keys().filter(|k| k.0 == vrf).map(|k| (k.1, Proto::Static, k.2)));
            there.retain(|k| k.0.is_ipv6() == v6);
            there.sort_by_key(|k| (k.0, k.1 != Proto::Kernel, k.2));
            there.dedup_by_key(|k| k.0);
            for (p, proto, sub) in there {
                let Some(a) = self.rib.attrs_of(vrf, &p, proto, sub) else { continue };
                let mut a = RouteAttrs { tag: table, distance: i.distance, ..a };
                if let Some(m) = &i.map {
                    let mut r = ::filter::Route {
                        metric: Some(a.metric), tag: table, proto: Some(Proto::Table), instance: table,
                        nexthop: a.group.nexthops().first().and_then(|n| n.gateway), ..::filter::Route::new(p)
                    };
                    if self.routing.route_map(m, &mut r) != Some(true) {
                        continue;
                    }
                    (a.metric, a.src) = (r.metric.unwrap_or(a.metric), r.src.or(a.src));
                }
                if multicast {
                    // Its next hops are not in a VRF of their own.
                    let hops = a.group.nexthops().iter().map(|n| NextHop { vrf: n.vrf.or(Some(VrfId::DEFAULT)), ..*n }).collect();
                    a.group = NextHopGroup::new(hops, a.group.recursive);
                }
                if new.get(&(multicast, p)).is_none_or(|o| (o.distance, o.tag) > (a.distance, a.tag)) {
                    new.insert((multicast, p), a);
                }
            }
        }
        let into = |multicast: bool| if multicast { rib::MULTICAST } else { 0 };
        for (m, p) in self.statics.imported.keys().filter(|p| !new.contains_key(p)) {
            self.rib.set(into(*m), *p, Proto::Table, Err(0));
        }
        for ((m, p), a) in new.iter().filter(|(p, a)| self.statics.imported.get(p) != Some(a)) {
            self.rib.set(into(*m), *p, Proto::Table, Ok(a));
        }
        self.statics.imported = new;
        let there = [false, true].map(|v6| self.statics.imported.keys().any(|k| k.0 && k.1.is_ipv6() == v6));
        if std::mem::replace(&mut self.statics.multicast, there) != there {
            self.clients.values_mut().filter(|c| c.sub.multicast_table).for_each(|c| (c.sink)(RibEvent::MulticastTable(there)));
        }
    }

    /// Bring routes that depend on the source address in line with the kernel; `all`: take
    /// them out of it.
    pub(super) fn sweep_sources(&mut self, all: bool) {
        let mut have = HashSet::new();
        let r = self.ctl.dump(libc::RTM_GETROUTE, &nl::rtmsg(true, 0, 0, 0, 0, 0, 0), |_| {}, |m| have.extend(net::parse_source_route(m.body)));
        if !matches!(r, Ok(true)) {
            // A kernel without IPv6, or a dump that changes disturbed.
            return;
        }
        let extra = if all { have.into_iter().collect() } else { self.rib.audit_sources(&have) };
        for (table, src, p) in extra {
            let mut b = nl::rtmsg(true, p.len(), table, 0, 0, 0, 0);
            b[2] = src.len();
            // Older kernels delete one next hop at a time, and there both metrics are used.
            for other in [false, true] {
                while self.ctl.request(libc::RTM_DELROUTE, 0, &b, |m| {
                    m.ip(libc::RTA_DST, p.addr());
                    m.ip(libc::RTA_SRC, src.addr());
                    m.u32(libc::RTA_TABLE, table);
                    m.u32(libc::RTA_PRIORITY, inline::metric(other));
                }).is_ok() {}
            }
        }
    }

    /// What others have in a table that we have just begun to follow.
    pub(super) fn read_table(&mut self, vrf: u32, table: u32) {
        let mut routes = vec![];
        for v6 in [false, true] {
            let r = self.ctl.dump(libc::RTM_GETROUTE, &nl::rtmsg(v6, 0, 0, 0, 0, 0, 0), |m| m.u32(libc::RTA_TABLE, table), |m| {
                routes.extend(parse_route(m.body).filter(|r| r.table == table && !rib::is_our_rtprot(r.proto)));
            });
            if let Err(e) = r.or_else(|e| if e.raw_os_error() == Some(libc::ENOENT) { Ok(true) } else { Err(e) }) {
                crate::log!("reading routes of table {table}: {e}");
            }
        }
        routes.into_iter().for_each(|r| self.add_foreign(vrf, r));
    }
}
