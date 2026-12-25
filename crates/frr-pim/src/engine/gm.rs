//! Group membership on links: the router side of IGMP (RFC 2236, 3376) and MLD
//! (RFC 2710, 3810), which differ only in packet formats.

use super::*;
use crate::wire::gm::{self, Gm, Query, Record, RecordType};
use std::collections::BTreeSet;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GmSource {
    /// When it is no longer wanted. 0 in exclude mode: the source is blocked.
    pub until: Ms,
    pub since: Ms,
    /// Queries about it still to be sent.
    pub queries: u8,
    told: Option<Member>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GmGroup {
    /// Somebody wants all sources but those listed.
    pub exclude: bool,
    /// End of exclude mode.
    pub until: Ms,
    pub sources: BTreeMap<IpAddr, GmSource>,
    pub since: Ms,
    /// Hosts that speak an old version are present until then, by version.
    old: [Ms; 3],
    /// Group-specific queries still to be sent, and when to send the next.
    pub queries: u8,
    pub query_at: Ms,
    pub last_reporter: Option<IpAddr>,
    told: bool,
    #[serde(skip)]
    pub(super) queued: Ms,
}

impl GmGroup {
    /// The version that the oldest hosts understand.
    pub fn version(&self, now: Ms, newest: u8) -> u8 {
        (1..newest).find(|v| self.old[*v as usize] > now).unwrap_or(newest)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GmStats {
    /// By version.
    /// By version, and kind: general, of a group, of a group and sources.
    pub queries: [[u32; 3]; 4],
    /// Queries that ask routers not to act.
    pub suppressed: u32,
    pub reports: [u32; 4],
    pub leaves: u32,
    pub queries_sent: [[u32; 3]; 4],
    pub received: u32,
    pub no_alert: u32,
    pub groups_peak: u32,
    pub sources_peak: u32,
    pub bad_checksum: u32,
    pub unsupported: u32,
    pub mtrace_query: u32,
    pub mtrace_response: u32,
    pub joins_sent: u32,
    pub joins_failed: u32,
}

/// Of one interface.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GmIf {
    pub groups: BTreeMap<IpAddr, GmGroup>,
    /// Another router sends the queries, until then.
    pub querier: Option<IpAddr>,
    pub other_until: Ms,
    pub query_at: Ms,
    /// Queries to come at the shorter interval.
    pub startup: u8,
    pub since: Ms,
    pub stats: GmStats,
    /// Memberships passed on to this interface from the others (IGMP proxy).
    pub proxied: BTreeSet<(IpAddr, Option<IpAddr>)>,
    /// Groups joined by configuration, as told to the system.
    pub joined: BTreeSet<(IpAddr, Option<IpAddr>)>,
}

/// Times in milliseconds that follow from the configuration.
impl GmConfig {
    pub fn newest(&self, v6: bool) -> u8 {
        self.version.unwrap_or(if v6 { 2 } else { 3 })
    }
    fn query(&self) -> Ms {
        self.query_interval as Ms * 1000
    }
    fn response(&self) -> Ms {
        self.max_response as Ms * 100
    }
    /// Last member query interval, and the time for all of them.
    fn last_member(&self) -> Ms {
        self.last_member_interval as Ms * 100
    }
    pub fn last_member_time(&self) -> Ms {
        self.last_member() * self.last_member_count() as Ms
    }
    pub fn last_member_count(&self) -> u8 {
        self.last_member_count.unwrap_or(self.robustness)
    }
    /// Group membership interval
    pub fn membership(&self) -> Ms {
        self.robustness as Ms * self.query() + self.response()
    }
    /// Other querier present interval
    pub fn other_querier(&self) -> Ms {
        self.robustness as Ms * self.query() + self.response() / 2
    }
}

fn kind(group: bool, sources: &[IpAddr]) -> usize {
    group as usize + (group && !sources.is_empty()) as usize
}

impl Engine {
    pub(super) fn gm_start(&mut self, v: u8) {
        let now = self.now;
        let Some(x) = self.vif_mut(v).filter(|x| x.conf.gm) else { return };
        x.gm = Some(Box::new(GmIf { startup: x.conf.igmp.robustness, query_at: now, since: now, ..GmIf::default() }));
        self.at(now, Key::GmIf(v));
        self.gm_configured(v);
    }

    /// Follow the configuration: joined and static groups, proxy.
    pub(super) fn gm_configured(&mut self, v: u8) {
        let Some(x) = self.vif(v) else { return };
        let on = x.gm.is_some();
        if on != x.conf.gm {
            if x.conf.gm {
                self.gm_start(v);
            } else {
                self.gm_stop(v);
            }
            return;
        }
        if !on {
            return;
        }
        let mut want = x.conf.igmp.joins.clone();
        if x.conf.igmp.proxy {
            want.extend(self.proxy_groups(v));
        }
        self.host_joins(v, want);
        let statics = self.vif(v).expect("exists").conf.igmp.statics.clone();
        let old = std::mem::replace(&mut self.vif_mut(v).expect("exists").statics, statics.clone());
        for (g, s) in old.symmetric_difference(&statics) {
            self.gm_tell(v, *s, *g);
        }
        self.gm_recheck(v);
    }

    pub(super) fn gm_stop(&mut self, v: u8) {
        self.host_joins(v, BTreeSet::new());
        let Some(x) = self.vif_mut(v) else { return };
        let Some(m) = x.gm.take() else { return };
        let mut all: Vec<_> = std::mem::take(&mut x.statics).into_iter().collect();
        all.extend(m.groups.iter().flat_map(|(g, e)| e.sources.keys().map(|s| (*g, Some(*s))).chain([(*g, None)])));
        for (g, s) in all {
            self.member(v, s, g, Member::None);
            self.proxy_update(g, s);
        }
    }

    fn host_joins(&mut self, v: u8, want: BTreeSet<(IpAddr, Option<IpAddr>)>) {
        let x = self.vifs[v as usize].as_mut().expect("exists");
        let Some(m) = &mut x.gm else { return };
        let i = x.link.ifindex;
        let keep: BTreeSet<_> = m.joined.intersection(&want).copied().collect();
        for (g, s) in m.joined.difference(&want) {
            let _ = self.io.host_join(i, *g, *s, false);
        }
        let mut now = keep;
        for (g, s) in &want {
            if now.contains(&(*g, *s)) {
                continue;
            }
            match self.io.host_join(i, *g, *s, true) {
                Ok(()) => {
                    m.stats.joins_sent += 1;
                    now.insert((*g, *s));
                }
                Err(e) => {
                    m.stats.joins_failed += 1;
                    self.last_error = Some(format!("{}: cannot join {g}: {e}", x.link.name));
                }
            }
        }
        m.joined = now;
    }

    // ---- Proxy ----

    fn proxy_groups(&self, v: u8) -> BTreeSet<(IpAddr, Option<IpAddr>)> {
        let mut want = BTreeSet::new();
        let x = self.vif(v).expect("exists");
        for o in self.active().filter(|o| o.vif != v && !o.conf.igmp.proxy) {
            want.extend(o.statics.iter().copied());
            for (g, e) in o.gm.iter().flat_map(|m| &m.groups) {
                if e.exclude {
                    want.insert((*g, None));
                } else {
                    want.extend(e.sources.keys().map(|s| (*g, Some(*s))));
                }
            }
        }
        if let Some(r) = &x.conf.igmp.proxy_route_map {
            let any = self.any();
            want.retain(|(g, s)| self.filters.route_map(r, s.unwrap_or(any), *g, &x.link.name) == Some(true));
        }
        want
    }

    /// Members on some interface have changed.
    fn proxy_update(&mut self, _g: IpAddr, _s: Option<IpAddr>) {
        let any = self.active().any(|x| x.conf.igmp.proxy);
        self.proxy_dirty |= any;
    }
    pub(super) fn proxy_sync(&mut self) {
        if std::mem::take(&mut self.proxy_dirty) {
            let list: Vec<u8> = self.active().filter(|x| x.conf.igmp.proxy).map(|x| x.vif).collect();
            for v in list {
                let mut want = self.proxy_groups(v);
                want.extend(self.vif(v).expect("exists").conf.igmp.joins.iter().copied());
                self.host_joins(v, want);
            }
        }
    }

    // ---- What members want ----

    /// Pass the membership of a source, or of the group, on to PIM.
    fn gm_tell(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr) {
        let ssm = self.is_ssm(g);
        let Some(x) = self.vif_mut(v) else { return };
        let fixed = x.statics.contains(&(g, s));
        let e = x.gm.as_mut().and_then(|m| m.groups.get_mut(&g));
        let m = match (s, e) {
            (_, None) => Member::None,
            (None, Some(e)) => {
                e.told = e.exclude && !ssm;
                if e.told { Member::Include } else { Member::None }
            }
            (Some(s), Some(e)) => {
                let exclude = e.exclude;
                match e.sources.get_mut(&s) {
                    None => Member::None,
                    Some(x) => {
                        let m = match (exclude, x.until) {
                            (false, _) => Member::Include,
                            (true, 0) if !ssm => Member::Exclude,
                            _ => Member::None,
                        };
                        x.told = Some(m);
                        m
                    }
                }
            }
        };
        let m = if fixed && !(s.is_none() && ssm) { Member::Include } else { m };
        self.member(v, s, g, m);
        self.proxy_update(g, s);
    }

    /// Compare with what PIM was told. `gone`: sources that were removed.
    fn gm_sync(&mut self, v: u8, g: IpAddr, gone: Vec<IpAddr>) {
        let ssm = self.is_ssm(g);
        let Some(m) = self.vif_mut(v).and_then(|x| x.gm.as_mut()) else { return };
        let mut todo: Vec<Option<IpAddr>> = gone.into_iter().map(Some).collect();
        if let Some(e) = m.groups.get(&g) {
            if e.told != (e.exclude && !ssm) {
                todo.push(None);
            }
            for (s, x) in &e.sources {
                let m = match (e.exclude, x.until) {
                    (false, _) => Member::Include,
                    (true, 0) if !ssm => Member::Exclude,
                    _ => Member::None,
                };
                if x.told != Some(m) {
                    todo.push(Some(*s));
                }
            }
            if !e.exclude && e.sources.is_empty() {
                todo.push(None);
                m.groups.remove(&g);
            }
        }
        todo.into_iter().for_each(|s| self.gm_tell(v, s, g));
        self.gm_arm(v, g);
    }

    pub(super) fn gm_arm(&mut self, v: u8, g: IpAddr) {
        let Some(e) = self.vif_mut(v).and_then(|x| x.gm.as_mut()).and_then(|m| m.groups.get_mut(&g)) else { return };
        let t = e.sources.values().map(|s| s.until).chain([e.until, e.query_at]).filter(|t| *t != 0).min().unwrap_or(0);
        if t != 0 && (e.queued == 0 || t < e.queued) {
            e.queued = t;
            self.at(t, Key::Gm(v, g));
        }
    }

    /// Do the filters of the interface admit this?
    fn gm_allowed(&self, v: u8, s: Option<IpAddr>, g: IpAddr) -> bool {
        let Some(x) = self.vif(v) else { return false };
        let any = s.unwrap_or(self.any());
        !self.filtered(v, any, g)
            && x.conf.igmp.access_list.as_ref().is_none_or(|l| self.filters.access_list(l, any, g) == Some(true))
            && x.conf.igmp.route_map.as_ref().is_none_or(|r| self.filters.route_map(r, any, g, &x.link.name) == Some(true))
    }

    /// Filters or limits have changed: drop what is no longer allowed.
    pub(super) fn gm_recheck(&mut self, v: u8) {
        let Some(m) = self.vif(v).and_then(|x| x.gm.as_ref()) else { return };
        let all: Vec<IpAddr> = m.groups.keys().copied().collect();
        for g in all {
            let whole = self.gm_allowed(v, None, g);
            let e = &self.vif(v).and_then(|x| x.gm.as_ref()).expect("exists").groups[&g];
            let gone: Vec<IpAddr> = e.sources.keys().copied().filter(|s| !self.gm_allowed(v, Some(*s), g)).collect();
            let e = self.vif_mut(v).and_then(|x| x.gm.as_mut()).and_then(|m| m.groups.get_mut(&g)).expect("exists");
            if !whole && e.exclude {
                e.exclude = false;
                e.until = 0;
                e.sources.retain(|_, s| s.until != 0);
            }
            e.sources.retain(|s, _| !gone.contains(s));
            // The SSM range may have changed as well.
            self.gm_sync(v, g, gone);
        }
    }

    // ---- Packets ----

    /// An IGMP message, or an MLD one.
    pub fn gm_packet(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, router_alert: bool, data: &[u8]) {
        let Some(v) = self.vif_by_index(ifindex).filter(|x| x.gm.is_some()).map(|x| x.vif) else { return };
        if self.v6 && !is_link_local(&src) && !src.is_unspecified() {
            return;
        }
        let v6 = self.v6;
        let x = self.vif_mut(v).expect("exists");
        if x.conf.igmp.require_router_alert && !router_alert {
            x.gm.as_mut().expect("checked").stats.no_alert += 1;
            return;
        }
        if !v6 && super::mtrace::is_mtrace(data) {
            let st = &mut x.gm.as_mut().expect("checked").stats;
            st.received += 1;
            *(if data[0] == gm::IGMP_MTRACE_QUERY { &mut st.mtrace_query } else { &mut st.mtrace_response }) += 1;
            return self.mtrace_packet(v, src, dst, data);
        }
        let newest = x.conf.igmp.newest(v6);
        let mine = x.is_mine(src);
        let st = &mut x.gm.as_mut().expect("checked").stats;
        st.received += 1;
        let Some(m) = Gm::decode(src, dst, data) else {
            st.unsupported += 1;
            return;
        };
        match m {
            Gm::Query(q) => {
                st.queries[q.version as usize & 3][kind(!q.group.is_unspecified(), &q.sources)] += 1;
                st.suppressed += q.suppress as u32;
                if !mine {
                    self.gm_query_received(v, src, q);
                }
            }
            Gm::OldReport { version, group } => {
                st.reports[version as usize & 3] += 1;
                if !is_link_scope(&group) && dst == group {
                    self.gm_record(v, src, Record { ty: RecordType::IsEx, group, sources: vec![] }, version);
                }
            }
            Gm::Leave { group } => {
                st.leaves += 1;
                if !is_link_scope(&group) {
                    self.gm_record(v, src, Record { ty: RecordType::ToIn, group, sources: vec![] }, if v6 { 1 } else { 2 });
                }
            }
            Gm::Report(l) => {
                let new = if v6 { 2 } else { 3 };
                st.reports[new as usize] += 1;
                if newest < new {
                    return;
                }
                for r in l {
                    if !is_link_scope(&r.group) {
                        self.gm_record(v, src, r, new);
                    }
                }
            }
        }
        self.settle();
    }

    fn gm_record(&mut self, v: u8, src: IpAddr, r: Record, version: u8) {
        use RecordType::*;
        let (now, g) = (self.now, r.group);
        let newest = if self.v6 { 2 } else { 3 };
        let ssm = self.is_ssm(g);
        let exclude = matches!(r.ty, IsEx | ToEx);
        // RFC 4604, 2.2.1: no exclude mode for source-specific groups.
        if ssm && exclude {
            return;
        }
        if exclude && !self.gm_allowed(v, None, g) {
            return;
        }
        let mut sources: Vec<IpAddr> = r.sources.into_iter().filter(|s| self.valid_source(*s)).collect();
        if !exclude {
            sources.retain(|s| self.gm_allowed(v, Some(*s), g));
        }
        let warn = self.conf.watermark;
        let x = self.vif_mut(v).expect("exists");
        let conf = x.conf.igmp.clone();
        let m = x.gm.as_mut().expect("checked");
        let known = m.groups.contains_key(&g);
        if !known {
            if (sources.is_empty() || matches!(r.ty, Block)) && !exclude {
                return;
            }
            if m.groups.len() as u64 >= conf.max_groups as u64 {
                let name = x.link.name.clone();
                self.last_error = Some(format!("{name}: the limit of {} groups is reached, ignoring {g}", conf.max_groups));
                return;
            }
        }
        let count = m.groups.len() + !known as usize;
        if warn.is_some_and(|w| count == w as usize) && !known {
            self.last_error = Some(format!("{count} groups on {}", x.link.name));
        }
        let gmi = conf.membership();
        let lmqt = if conf.immediate_leave { 0 } else { conf.last_member_time() };
        let m = self.vif_mut(v).expect("exists").gm.as_mut().expect("checked");
        let e = m.groups.entry(g).or_insert_with(|| GmGroup { since: now, ..GmGroup::default() });
        e.last_reporter = Some(src);
        if version < newest && exclude {
            e.old[version as usize] = now + gmi;
        }
        // RFC 3376, 7.3.2: old hosts cannot repeat what they want of sources.
        let compat = e.version(now, newest);
        let (mut ty, oldest) = (r.ty, if self.v6 { 0 } else { 1 });
        if compat < newest {
            match ty {
                Block => return,
                ToEx => sources.clear(),
                ToIn if compat == oldest => return,
                _ => {}
            }
        }
        if compat < newest && ty == ToEx {
            ty = IsEx;
        }
        let e = self.vif_mut(v).expect("exists").gm.as_mut().expect("checked").groups.get_mut(&g).expect("exists");
        let set: BTreeSet<IpAddr> = sources.iter().copied().collect();
        let mut gone = vec![];
        let mut ask: Vec<IpAddr> = vec![];
        let mut ask_group = false;
        let max = conf.max_sources as usize;
        let mut full = false;
        let mut put = |l: &mut BTreeMap<IpAddr, GmSource>, s: IpAddr, until: Ms| {
            if let Some(x) = l.get_mut(&s) {
                x.until = until;
            } else if l.len() >= max {
                full = true;
            } else {
                l.insert(s, GmSource { until, since: now, ..GmSource::default() });
            }
        };
        match ty {
            IsIn | Allow | ToIn => {
                if ty == ToIn {
                    ask = e.sources.iter().filter(|(s, x)| x.until != 0 && !set.contains(s)).map(|x| *x.0).collect();
                    ask_group = e.exclude;
                }
                set.iter().for_each(|s| put(&mut e.sources, *s, now + gmi));
            }
            IsEx | ToEx => {
                let old = e.until;
                if e.exclude {
                    gone = e.sources.keys().filter(|s| !set.contains(s)).copied().collect();
                    let t = if ty == IsEx { now + gmi } else { old };
                    for s in &set {
                        if !e.sources.contains_key(s) {
                            put(&mut e.sources, *s, t);
                        }
                    }
                    if ty == ToEx {
                        ask = e.sources.iter().filter(|(s, x)| x.until != 0 && set.contains(s)).map(|x| *x.0).collect();
                    }
                } else {
                    gone = e.sources.keys().filter(|s| !set.contains(s)).copied().collect();
                    if ty == ToEx {
                        ask = e.sources.keys().filter(|s| set.contains(s)).copied().collect();
                    }
                    for s in &set {
                        if !e.sources.contains_key(s) {
                            put(&mut e.sources, *s, 0);
                        }
                    }
                }
                e.sources.retain(|s, _| !gone.contains(s));
                e.exclude = true;
                e.until = now + gmi;
            }
            Block => {
                if e.exclude {
                    for s in &set {
                        if !e.sources.contains_key(s) {
                            let t = e.until;
                            put(&mut e.sources, *s, t);
                        }
                    }
                }
                ask = e.sources.iter().filter(|(s, x)| x.until != 0 && set.contains(s)).map(|x| *x.0).collect();
            }
        }
        if full {
            self.last_error = Some(format!("the limit of {max} sources for {g} is reached"));
        }
        let querier = self.vif(v).expect("exists").gm.as_ref().expect("checked").querier.is_none();
        let e = self.vif_mut(v).expect("exists").gm.as_mut().expect("checked").groups.get_mut(&g).expect("exists");
        // Only the querier asks if there are other members, unless there is no
        // need to ask.
        if querier || lmqt == 0 {
            let n = conf.last_member_count();
            for s in ask {
                let x = e.sources.get_mut(&s).expect("just listed");
                if x.until > now + lmqt {
                    x.until = now + lmqt;
                    x.queries = n;
                    e.query_at = now;
                }
            }
            if ask_group && e.until > now + lmqt {
                e.until = now + lmqt;
                e.queries = n;
                e.query_at = now;
            }
            if lmqt == 0 {
                e.query_at = 0;
                e.queries = 0;
                e.sources.values_mut().for_each(|s| s.queries = 0);
            }
        }
        self.gm_sync(v, g, gone);
        self.gm_timer(v, g);
        let m = self.vif_mut(v).expect("exists").gm.as_mut().expect("checked");
        m.stats.groups_peak = m.stats.groups_peak.max(m.groups.len() as u32);
    }

    // ---- Queries ----

    fn gm_send(&mut self, v: u8, g: Option<IpAddr>, suppress: bool, sources: Vec<IpAddr>, version: u8) {
        let v6 = self.v6;
        let Some(x) = self.vif_mut(v) else { return };
        let c = &x.conf.igmp;
        let all: IpAddr = if v6 { Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).into() } else { Ipv4Addr::new(224, 0, 0, 1).into() };
        let any: IpAddr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        let k = kind(g.is_some(), &sources);
        let q = Query {
            version,
            group: g.unwrap_or(any),
            max_resp_ms: if g.is_some() { c.last_member() } else { c.response() } as u32,
            suppress,
            qrv: c.robustness,
            qqi: c.query_interval as u32,
            sources,
        };
        let dst = g.unwrap_or(all);
        let to = SendTo { ifindex: x.link.ifindex, src: x.addr, dst, proto: if v6 { gm::ICMPV6 } else { gm::IGMP }, ttl: 1 };
        x.gm.as_mut().expect("checked").stats.queries_sent[version as usize & 3][k] += 1;
        let b = Gm::Query(q).encode(to.src, dst);
        self.io.send(to, &b);
    }

    /// `ip igmp generate-query-once`
    pub fn gm_query_once(&mut self, ifname: &str, version: Option<u8>) -> bool {
        let Some(x) = self.active().find(|x| x.link.name == ifname && x.gm.is_some()) else { return false };
        let (v, ver) = (x.vif, version.unwrap_or(x.conf.igmp.newest(self.v6)));
        self.gm_send(v, None, false, vec![], ver);
        true
    }

    pub(super) fn gm_if_timer(&mut self, v: u8) {
        let (now, v6) = (self.now, self.v6);
        let Some(x) = self.vif_mut(v) else { return };
        let c = x.conf.igmp.clone();
        let Some(m) = &mut x.gm else { return };
        if m.querier.is_some() && m.other_until <= now {
            m.querier = None;
            m.query_at = now;
        }
        let mut send = false;
        if m.querier.is_none() && m.query_at <= now {
            send = true;
            let wait = if m.startup > 1 {
                m.startup -= 1;
                c.query() / 4
            } else {
                m.startup = 0;
                c.query()
            };
            m.query_at = now + wait;
        }
        let t = if m.querier.is_some() { m.other_until } else { m.query_at };
        self.at(t, Key::GmIf(v));
        if send {
            self.gm_send(v, None, false, vec![], c.newest(v6));
        }
    }

    fn gm_query_received(&mut self, v: u8, src: IpAddr, q: Query) {
        let now = self.now;
        let x = self.vif_mut(v).expect("exists");
        let c = x.conf.igmp.clone();
        let me = x.addr;
        let m = x.gm.as_mut().expect("checked");
        if src < me && !src.is_unspecified() && m.querier.is_none_or(|o| src <= o) {
            m.querier = Some(src);
            m.other_until = now + c.other_querier();
            let t = m.other_until;
            self.at(t, Key::GmIf(v));
        }
        // Somebody has left: the timers have to follow the querier's.
        if q.suppress || q.group.is_unspecified() {
            return;
        }
        let at = now + c.last_member_time();
        let m = self.vif_mut(v).expect("exists").gm.as_mut().expect("checked");
        let Some(e) = m.groups.get_mut(&q.group) else { return };
        if q.sources.is_empty() {
            if e.until != 0 {
                e.until = e.until.min(at);
            }
        } else {
            for s in &q.sources {
                if let Some(x) = e.sources.get_mut(s).filter(|x| x.until != 0) {
                    x.until = x.until.min(at);
                }
            }
        }
        self.gm_arm(v, q.group);
    }

    pub(super) fn gm_timer(&mut self, v: u8, g: IpAddr) {
        let (now, v6) = (self.now, self.v6);
        let Some(x) = self.vif_mut(v) else { return };
        let c = x.conf.igmp.clone();
        let Some(e) = x.gm.as_mut().and_then(|m| m.groups.get_mut(&g)) else { return };
        e.queued = 0;
        let mut gone = vec![];
        if e.exclude && e.until <= now {
            // Back to include mode, with the sources that are asked for.
            e.exclude = false;
            e.until = 0;
            gone.extend(e.sources.iter().filter(|x| x.1.until == 0).map(|x| *x.0));
        }
        for (s, x) in &mut e.sources {
            if x.until != 0 && x.until <= now {
                if e.exclude {
                    x.until = 0;
                } else {
                    gone.push(*s);
                }
            }
        }
        e.sources.retain(|s, _| !gone.contains(s));

        let mut send: Vec<(bool, Vec<IpAddr>)> = vec![];
        let version = c.newest(v6);
        if e.query_at != 0 && e.query_at <= now {
            let late = now + c.last_member_time();
            if e.queries > 0 {
                e.queries -= 1;
                send.push((e.until > late, vec![]));
            }
            // Sources that somebody has asked for since are queried separately, so
            // that other routers do not shorten their timers.
            for renewed in [false, true] {
                let l: Vec<IpAddr> = e.sources.iter().filter(|x| x.1.queries > 0 && (x.1.until > late) == renewed).map(|x| *x.0).collect();
                l.iter().for_each(|s| e.sources.get_mut(s).expect("listed").queries -= 1);
                l.chunks(300).for_each(|l| send.push((renewed, l.to_vec())));
            }
            let more = e.queries > 0 || e.sources.values().any(|s| s.queries > 0);
            e.query_at = if more { now + c.last_member() } else { 0 };
        }
        for (suppress, sources) in send {
            // Old queries cannot say that somebody has answered already.
            if version < if v6 { 2 } else { 3 } && (suppress || !sources.is_empty()) {
                continue;
            }
            self.gm_send(v, Some(g), suppress, sources, version);
        }
        self.gm_sync(v, g, gone);
    }

    /// `clear ip igmp interfaces`
    pub fn gm_clear(&mut self) {
        let list: Vec<u8> = self.active().filter(|x| x.gm.is_some()).map(|x| x.vif).collect();
        for v in list {
            self.gm_stop(v);
            self.gm_start(v);
        }
        self.settle();
    }
}
