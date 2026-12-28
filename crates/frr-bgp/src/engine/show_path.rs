//! Tables and routes in the format of FRR, for people and as JSON.

use super::show::Cursor;
use super::*;
use crate::decision::Ctx;
use crate::text;
use crate::wire::aspath;
use crate::wire::nlri::{self, RouteDist};
use serde_json::{json, Map, Value};
use std::cell::Cell;
use std::fmt::Write;

const ORIGIN: [&str; 3] = ["IGP", "EGP", "incomplete"];

/// Which paths of a table to show.
pub(super) type Want<'a> = &'a dyn Fn(KeyRef<'_>, DestId, &Path) -> bool;
/// A path in full, with these attributes: of the table, or as they were received or sent.
type Shown<'a> = (Path, &'a Rank, &'a Attrs);

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Style {
    Short,
    /// The same with route and route distinguisher in each line.
    Each,
    Detail,
    /// Paths that policy refused, and others as they were received.
    Received,
    /// The same in full.
    ReceivedDetail,
    /// Labels of the routes.
    Tags,
    /// Gateways and router MACs.
    Overlay,
}

/// How a path does in the decision process.
pub(super) struct Rank {
    pub best: bool,
    pub valid: bool,
    pub reason: &'static str,
    pub metric: u32,
    /// Hidden by an aggregate.
    pub suppressed: bool,
    /// One of several that are used, the best included.
    pub multi: bool,
}

/// `Wed Dec 23 11:03:06 2026`
pub(super) fn date(epoch: i64) -> String {
    let t = jiff::Timestamp::from_second(epoch).unwrap_or_default().to_zoned_datetime(jiff::tz::TimeZone::system());
    t.strftime("%a %b %e %H:%M:%S %Y").to_string()
}

/// Time of something `ago` seconds in the past, as FRR shows it in JSON.
pub(super) fn when(ago: u64) -> (i64, String) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    (now.saturating_sub(ago) as i64, format!("{}:{:02}:{:02}:{:02}", ago / 86400, ago / 3600 % 24, ago / 60 % 60, ago % 60))
}

pub(super) fn rd_of(f: Family, k: KeyRef<'_>) -> Option<RouteDist> {
    let KeyRef::Raw(b) = k else { return None };
    match f {
        Family::V4Vpn | Family::V6Vpn | Family::V4VpnFlowspec | Family::V6VpnFlowspec => Some(RouteDist(b.get(..8)?.try_into().ok()?)),
        Family::Evpn => Some(RouteDist(b.get(1..9)?.try_into().ok()?)),
        _ => None,
    }
}

/// Name of a route below its route distinguisher.
pub(super) fn name_of(f: Family, k: KeyRef<'_>) -> String {
    let mut s = String::new();
    k.put(&mut s, f);
    match rd_of(f, k).map(|rd| format!("{rd}:")) {
        Some(rd) => s.strip_prefix(&rd).map_or(s.clone(), String::from),
        None => s,
    }
}

pub(super) const LEGEND: &str = "Status codes:  s suppressed, d damped, h history, u unsorted, * valid, > best, = multipath,\n               i internal, r RIB-failure, S Stale, R Removed\nNexthop codes: @NNN nexthop's vrf id, < announce-nh-self\nOrigin codes:  i - IGP, e - EGP, ? - incomplete\nRPKI validation codes: V valid, I invalid, N Not found\n\n";
const STATUS: &str = "Status codes:  s suppressed, d damped, h history, u unsorted, * valid, > best, = multipath,\n               i internal, r RIB-failure, S Stale, R Removed\n";
const LS_KEYS: &str = "Prefix codes: E link, V node, T IP reachable prefix, S SRv6 SID, U unknown\n          I identifier, N local node, R remote node, L link, P prefix, S SID\n          L1/L2 IS-IS level 1/2, O OSPFv2, O3 OSPFv3, D direct, ST static, B BGP\n          a area ID, l link ID, t topology ID, s ISO ID, c AS number, b BGP-LS identifier\n          r router ID, q BGP router ID, i interface address, n neighbor address\n          p prefix, sd SRv6 SID, br BGP route type\n";
const EVPN_KEYS: &str = "EVPN type-1 prefix: [1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]\nEVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]:[IPlen]:[IP]\nEVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]\nEVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]\nEVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]\n";

impl Engine {
    /// Call `g` with a function that says how the paths of a destination do. `why`: also the
    /// reason, for which the decision process has to run again.
    pub(super) fn judge<R>(&self, i: usize, f: Family, tab: &Tab, why: bool, g: impl FnOnce(&dyn Fn(DestId, &mut Vec<Rank>)) -> R) -> R {
        let infos: Vec<PeerInfo> = self.peers.iter().map(|p| p.as_ref().map_or(decision::LOCAL_PEER, |p| p.info())).collect();
        let need: Vec<bool> = (0..self.peers.len()).map(|p| self.needs_connected(p as PeerId)).collect();
        let cur: Cell<(DestId, Option<Prefix>)> = Default::default();
        let origin = |p: &Path| tab.origin.get(&(cur.get().0, p.path_id)).copied();
        let nexthop = |p: &Path, e: &crate::store::Entry, from: PeerId| self.usable(f, p, e.nh, from, need[from as usize]);
        let mac = |a: &Attrs| evpn::rank(a, &|e| self.evpn.attached(e));
        let cx = Ctx {
            conf: &self.insts[i].conf,
            store: &self.store,
            peers: &|p| infos[p as usize],
            nexthop: &nexthop,
            origin: &origin,
            distance: &|p| self.distance(i, f, cur.get().1, p, origin(p).map_or(p.peer, |o| o.1)),
            equal_cluster: self.insts[i].conf.af[f as usize].equal_cluster,
            mac: (f == Family::Evpn).then_some(&mac),
        };
        g(&|d, out| {
            let q = tab.t.key(d).prefix(f);
            cur.set((d, q));
            let best = tab.t.dest(d).best as usize;
            let paths = tab.t.paths(d);
            let reason = match why.then(|| decision::select(&cx, paths, None, (1, 1), &mut vec![])) {
                // It may be the best only because it was the first of equal ones.
                Some(s) if s.best != Some(best) => "Older Path",
                s => s.map_or("", |s| s.reason),
            };
            let several = paths.iter().any(|p| p.flags & P_MULTIPATH != 0);
            let pol = &self.conf.policies;
            let rank = |(i, p): (usize, &Path)| {
                let (a, from) = origin(p).unwrap_or((p.attr, p.peer));
                let (ok, metric) = if from == LOCAL { (true, 0) } else { nexthop(p, self.store.get(a), from) };
                Rank {
                    best: i == best,
                    valid: ok && p.flags & P_FILTERED == 0,
                    reason: if i == best { reason } else { "" },
                    metric,
                    suppressed: p.path_id != PID_AGGREGATE && q.is_some_and(|q| tab.aggs.iter().any(|x| x.suppresses(&q, &self.store.get(p.attr).attrs, pol))),
                    multi: several && i == best || p.flags & P_MULTIPATH != 0,
                }
            };
            out.clear();
            out.extend(paths.iter().enumerate().map(rank));
        })
    }

    /// The neighbour that a path came from, also if it was leaked.
    fn source(&self, tab: &Tab, d: DestId, p: &Path) -> Option<&Peer> {
        let from = tab.origin.get(&(d, p.path_id)).filter(|_| p.peer == LOCAL).map_or(p.peer, |o| o.1);
        (from != LOCAL).then(|| self.peers[from as usize].as_ref()).flatten()
    }

    fn internal(p: Option<&Peer>) -> &'static str {
        match p.map(|p| p.kind) {
            Some(PeerKind::Ibgp) => "internal",
            Some(PeerKind::Confed) => "confed-external",
            _ => "external",
        }
    }

    pub(super) fn table_head(&self, inst: usize, f: Family, version: u64, style: Style) -> String {
        let i = &self.insts[inst];
        match style {
            Style::Tags => return "   Network          Next Hop      In tag/Out tag\n".into(),
            Style::Overlay => return "   Network          Next Hop      EthTag    Overlay Index   RouterMac\n".into(),
            Style::Detail if f == Family::Evpn => return EVPN_KEYS.into(),
            _ => {}
        }
        if style == Style::Detail && f != Family::LinkState {
            return format!(
                "BGP table version is {version}, local router ID is {}, vrf id {}\nDefault local pref {}, local AS {}\n",
                i.router_id, i.vrf.0, i.conf.default_local_pref, self.asn(i.conf.asn)
            );
        }
        let mut o = format!("BGP table version is {version}, local router ID is {}", i.router_id);
        if f == Family::Evpn {
            o += &format!("\n{STATUS}Origin codes:  i - IGP, e - EGP, ? - incomplete\n{EVPN_KEYS}\n   Network          Next Hop            Metric LocPrf Weight Path\n");
            return o;
        }
        let _ = write!(o, ", vrf id {}\nDefault local pref {}, local AS {}\n{STATUS}", i.vrf.0, i.conf.default_local_pref, self.asn(i.conf.asn));
        o += "Nexthop codes: @NNN nexthop's vrf id, < announce-nh-self\nOrigin codes:  i - IGP, e - EGP, ? - incomplete\nRPKI validation codes: V valid, I invalid, N Not found\n";
        if f == Family::LinkState {
            o += LS_KEYS;
        }
        if style != Style::Detail {
            o += match self.wide {
                true => "\n     Network                                      Next Hop                                  Metric LocPrf Weight Path\n",
                false => "\n     Network          Next Hop            Metric LocPrf Weight Path\n",
            };
        }
        o
    }

    pub(super) fn rpki_state(&self, inst: usize, f: Family, k: KeyRef<'_>, a: &Attrs) -> u8 {
        let q = matches!(f, Family::V4Unicast | Family::V6Unicast).then(|| k.prefix(f)).flatten();
        q.map_or(0, |q| self.vrps(inst).validate(&q, aspath::origin_as(&a.as_path)))
    }

    pub(super) fn status(o: &mut String, p: &Path, r: &Rank, internal: bool, rpki: u8) {
        let a = match p.flags {
            f if f & P_STALE != 0 => 'S',
            _ if r.suppressed => 's',
            _ if r.valid || p.flags & P_FILTERED != 0 => '*',
            _ => ' ',
        };
        let b = if r.best { '>' } else if p.flags & P_DAMPED != 0 { 'd' } else if r.multi { '=' } else { ' ' };
        let v = match rpki {
            crate::rpki::VALID => 'V',
            crate::rpki::INVALID => 'I',
            crate::rpki::NOT_FOUND => 'N',
            _ => ' ',
        };
        o.extend([v, a, b, if internal { 'i' } else { ' ' }]);
    }

    /// A neighbour's name, after the name of its host with `bgp default show-hostname`.
    pub(super) fn shown(&self, p: &Peer) -> String {
        match p.hostname() {
            Some(h) if self.insts[p.inst].conf.show_hostname => format!("{h}({})", p.name()),
            _ => p.name(),
        }
    }

    /// Communities, with the names from `bgp community alias`.
    pub(super) fn named(&self, s: String) -> String {
        let l = &self.conf.policies.aliases;
        if l.is_empty() {
            return s;
        }
        let name = |c: &str| l.iter().find(|(_, v)| v.iter().any(|x| x == c)).map(|x| x.0.clone());
        s.split(' ').map(|c| name(c).unwrap_or(c.into())).collect::<Vec<_>>().join(" ")
    }

    /// The host that a next hop was learned from, with `bgp default show-nexthop-hostname`.
    fn nexthop_host(&self, src: Option<&Peer>) -> String {
        src.filter(|p| self.insts[p.inst].conf.show_nh_hostname).and_then(Peer::hostname).map_or(String::new(), |h| format!("({h})"))
    }

    /// One line after the status, or more if the name is long.
    /// The instance to which the next hop belongs if it is not the one of the table, and whether we
    /// announce ourselves instead of it.
    fn leaked(&self, inst: usize, f: Family, a: &Attrs) -> (Option<usize>, bool) {
        let other = (f != Family::Evpn && a.scope as usize != inst).then_some(a.scope as usize).filter(|i| *i < self.insts.len());
        let own = other.is_some() && matches!(f, Family::V4Unicast | Family::V6Unicast) && !a.x().chosen_nh;
        (other, own || a.has(attr::F_SELF))
    }

    /// All next hops. `r`: with all about each.
    pub(super) fn hops_json(&self, f: Family, a: &Attrs, src: Option<&Peer>, r: Option<&Rank>) -> Value {
        let ll = a.x().nh_ll.filter(|l| *l != [0; 16]).map(|l| IpAddr::V6(l.into()));
        let via_ll = ll.is_some() && ll == Some(tracked_nexthop(a));
        let one = |ip: IpAddr, used: bool, local: bool| {
            let mut m = Map::new();
            m.insert("ip".into(), ip.to_string().into());
            let host = match src {
                    Some(p) => p.hostname(),
                    None => Some(self.hostname.as_str()).filter(|h| !h.is_empty()),
                };
                m.extend(host.map(|h| ("hostname".into(), h.into())));
            m.insert("afi".into(), if ip.is_ipv4() { "ipv4" } else { "ipv6" }.into());
            if ip.is_ipv6() {
                m.insert("scope".into(), if local { "link-local" } else { "global" }.into());
                if !local {
                    m.insert("linkLocalOnly".into(), matches!(ip, IpAddr::V6(x) if x.is_unicast_link_local()).into());
                }
                m.insert("length".into(), if ll.is_some() { 32 } else { 16 }.into());
            }
            if let Some(r) = r {
                m.insert("metric".into(), r.metric.into());
                m.insert("accessible".into(), r.valid.into());
            }
            if used {
                m.insert("used".into(), true.into());
            }
            Value::from(m)
        };
        let mut v = vec![one(nexthop(f, a), !via_ll, false)];
        v.extend(ll.map(|l| one(scope::bare(l), via_ll, true)));
        v.into()
    }

    /// The same as JSON.
    fn leaked_json(&self, inst: usize, f: Family, a: &Attrs, m: &mut Map<String, Value>) {
        let (vrf, own) = self.leaked(inst, f, a);
        if let Some(v) = vrf {
            m.insert("nhVrfId".into(), self.insts[v].vrf.0.into());
            m.insert("nhVrfName".into(), self.vname(v).into());
        }
        if own {
            m.insert("announceNexthopSelf".into(), true.into());
        }
    }

    pub(super) fn short(&self, o: &mut String, inst: usize, f: Family, name: &str, a: &Attrs, src: Option<&Peer>) {
        // What was written since `start` is a column of this width.
        let fill = |o: &mut String, start: usize, width: usize, next: usize| match width.saturating_sub(o.len() - start) {
            0 => {
                o.push('\n');
                text::spaces(o, next);
            }
            n => text::spaces(o, n),
        };
        o.push(' ');
        if f.flowspec() {
            let _ = write!(o, "{:18}", if name.is_empty() { name.into() } else { format!(" {name:<30}") });
            text::spaces(o, if name.is_empty() { 0 } else { 17 });
        } else {
            let start = o.len();
            o.push_str(name);
            fill(o, start, if self.wide { 45 } else { 17 }, 20);
            let start = o.len();
            text::address(o, nexthop(f, a));
            o.push_str(&self.nexthop_host(src));
            let (vrf, own) = self.leaked(inst, f, a);
            if let Some(v) = vrf.filter(|v| self.insts[*v].conf.vrf.is_some()) {
                let _ = write!(o, "@{}", self.insts[v].vrf.0);
            }
            o.push_str(if own { "<" } else { "" });
            fill(o, start, if self.wide { 41 } else { 16 }, 36);
        }
        let (med, worst) = (a.has(attr::F_MED), src.is_some_and(|s| self.insts[s.inst].conf.med_missing_worst));
        let number = |o: &mut String, v: Option<u32>, w: usize| match v {
            Some(v) => text::right(o, v, w),
            None => text::spaces(o, w),
        };
        number(o, if med { Some(a.med) } else { worst.then_some(u32::MAX) }, if self.wide { 7 } else { 10 });
        number(o, a.has(attr::F_LOCAL_PREF).then_some(a.local_pref), 7);
        number(o, Some(a.weight), 7);
        o.push(' ');
        let start = o.len();
        aspath::put(o, &a.as_path, self.conf.notation);
        if o.len() > start {
            o.push(' ');
        }
        o.push_str(["i\n", "e\n", "?\n"][a.origin.min(2) as usize]);
        if f == Family::Evpn {
            if let Some(n) = evpn::Nlri::parse(&a.x().nlri).filter(|n| n.esi != [0; 10] && matches!(n.kind, evpn::Kind::Host { .. } | evpn::Kind::Prefix { .. })) {
                let _ = writeln!(o, "{:20}ESI:{}", "", nlri::octets(&n.esi));
            }
            if !a.ecomm.is_empty() {
                let _ = writeln!(o, "{:20}{}", "", attr::ecomm_string(a));
            }
        }
        if f.vpn() {
            let _ = write!(o, "    UN={} EC{{{}}}", nexthop(f, a), attr::ecomm_string(a));
            if a.label != 0 {
                let _ = write!(o, " label={}", a.label >> 4);
            }
            o.push('\n');
        }
    }

    fn special(&self, o: &mut String, style: Style, name: &str, a: &Attrs) {
        let _ = write!(o, " {name:<17}");
        if name.len() >= 17 {
            let _ = write!(o, "\n{:20}", "");
        }
        let _ = write!(o, "{:<16}", scope::bare(a.nexthop).to_string());
        let n = evpn::Nlri::parse(&a.x().nlri);
        if style == Style::Tags {
            let label = match n.map(|n| n.kind) {
                Some(evpn::Kind::Ead { label }) => label,
                Some(evpn::Kind::Host { vni, .. } | evpn::Kind::Prefix { vni, .. }) => vni,
                _ => a.label >> 4,
            };
            let _ = writeln!(o, " notag/{label}");
            return;
        }
        let gw = match n.map(|n| n.kind) {
            Some(evpn::Kind::Prefix { gateway, .. }) => gateway.map_or("/0.0.0.0".into(), |g| format!("/{g}")),
            _ => String::new(),
        };
        let _ = writeln!(o, "{gw}{}", evpn::router_mac(a).map_or(String::new(), |m| format!("/{}", nlri::octets(&m))));
    }

    /// A line of an EVPN network as JSON.
    pub(super) fn path_short_json(&self, inst: usize, tab: &Tab, d: DestId, name: &str, p: &Path, r: &Rank) -> Value {
        self.short_json(inst, Family::Evpn, name, p, r, &self.store.get(p.attr).attrs, self.source(tab, d, p), 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn short_json(&self, inst: usize, f: Family, name: &str, p: &Path, r: &Rank, a: &Attrs, src: Option<&Peer>, rpki: u8) -> Value {
        let mut m = Map::new();
        let flags = [
            ("valid", r.valid),
            ("damped", p.flags & P_DAMPED != 0),
            ("stale", p.flags & P_STALE != 0),
            ("suppressed", r.suppressed),
            ("multipath", r.multi && !r.best),
            ("bestpath", r.best),
        ];
        m.extend(flags.into_iter().filter(|x| x.1).map(|x| (x.0.into(), true.into())));
        if r.best {
            m.insert("selectionReason".into(), r.reason.into());
        }
        m.insert("pathFrom".into(), Self::internal(src).into());
        if f == Family::Evpn {
            m.extend(evpn_fields(a, false));
        } else if let Some((q, l)) = name.rsplit_once('/').and_then(|(q, l)| Some((q, l.parse::<u8>().ok()?))) {
            m.extend([("prefix".into(), q.into()), ("prefixLen".into(), l.into()), ("network".into(), name.into())]);
        }
        if a.has(attr::F_MED) {
            m.insert("metric".into(), a.med.into());
        }
        if a.has(attr::F_LOCAL_PREF) {
            m.insert("locPrf".into(), a.local_pref.into());
        }
        m.insert("weight".into(), a.weight.into());
        m.insert("peerId".into(), src.map_or("(unspec)".into(), |s| s.name()).into());
        m.insert("path".into(), self.path_text(a).into());
        m.insert("origin".into(), ORIGIN[a.origin.min(2) as usize].into());
        if let Some(v) = [(crate::rpki::VALID, "valid"), (crate::rpki::INVALID, "invalid"), (crate::rpki::NOT_FOUND, "not found")].iter().find(|x| x.0 == rpki) {
            m.insert("rpkiValidationState".into(), v.1.into());
        }
        if f == Family::Evpn && !a.ecomm.is_empty() {
            m.insert("extendedCommunity".into(), json!({ "string": attr::ecomm_string(a) }));
        }
        if a.label != 0 {
            m.insert("remoteLabel".into(), (a.label >> 4).into());
        }
        self.leaked_json(inst, f, a, &mut m);
        m.insert("nexthops".into(), self.hops_json(f, a, src, None));
        m.into()
    }

    /// Everything about one path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn detail(&self, o: &mut String, inst: usize, f: Family, tab: &Tab, d: DestId, p: &Path, r: &Rank, a: &Attrs) {
        let x = a.x();
        let src = self.source(tab, d, p);
        if f == Family::Evpn {
            let _ = writeln!(o, "  Route {}{}", name_of(f, tab.t.key(d)), evpn_vni(a).map_or(String::new(), |v| format!(" VNI {v}")));
        }
        if let Some((from, vni)) = self.imported_from(inst, f, p) {
            let _ = writeln!(o, "  Imported from {from}{vni}");
        }
        let path = self.path_text(a);
        let _ = write!(o, "  {}", if path.is_empty() { "Local" } else { &path });
        if let Some((n, id)) = x.aggregator {
            let _ = write!(o, ", (aggregated by {} {})", self.asn(n), Ipv4Addr::from(id));
        }
        let af = src.and_then(|s| s.af(f));
        for (on, s) in [
            (af.is_some_and(|a| a.rr_client), "Received from a RR-client"),
            (af.is_some_and(|a| a.rs_client), "Received from a RS-client"),
            (p.flags & P_DAMPED != 0, "suppressed due to dampening"),
            (p.flags & P_INFEASIBLE != 0, "refused by flowspec-validation"),
            (p.flags & P_LLGR != 0, "long-lived stale"),
            (p.flags & P_STALE != 0, "stale"),
            (r.suppressed, "suppressed"),
        ] {
            if on {
                let _ = write!(o, ", ({s})");
            }
        }
        let _ = write!(o, "\n    {}{}", nexthop(f, a), self.nexthop_host(src));
        if !r.valid {
            *o += " (inaccessible)";
        } else if r.metric > 0 {
            let _ = write!(o, " (metric {})", r.metric);
        }
        let _ = match src {
            Some(s) => write!(o, " from {} ({})", self.shown(s), Ipv4Addr::from(x.originator.unwrap_or(s.remote_id))),
            None => write!(o, " from 0.0.0.0 ({})", self.insts[inst].router_id),
        };
        let (vrf, own) = self.leaked(inst, f, a);
        if let Some(v) = vrf {
            let _ = write!(o, " vrf {}({})", self.vname(v), self.insts[v].vrf.0);
        }
        *o += if own { " announce-nh-self\n" } else { "\n" };
        if let Some(l) = x.nh_ll.filter(|l| *l != [0; 16]).map(|l| IpAddr::V6(l.into())) {
            let _ = writeln!(o, "    ({}){}", scope::bare(l), if tracked_nexthop(a) == l { " (used)" } else { "" });
        }
        let _ = write!(o, "      Origin {}", ORIGIN[a.origin.min(2) as usize]);
        if a.has(attr::F_MED) {
            let _ = write!(o, ", metric {}", a.med);
        } else if src.is_some() && self.insts[inst].conf.med_missing_worst {
            let _ = write!(o, ", metric {}", u32::MAX);
        }
        if a.has(attr::F_LOCAL_PREF) {
            let _ = write!(o, ", localpref {}", a.local_pref);
        }
        if let Some(v) = x.aigp {
            let _ = write!(o, ", aigp-metric {v}");
        }
        if a.weight != 0 {
            let _ = write!(o, ", weight {}", a.weight);
        }
        if x.tag != 0 {
            let _ = write!(o, ", tag {}", x.tag);
        }
        if let Some(v) = x.otc {
            let _ = write!(o, ", otc {}", self.asn(v));
        }
        *o += if r.valid { ", valid" } else { ", invalid" };
        let kind = match (src, p.path_id) {
            (Some(_), _) => Self::internal(src),
            (_, PID_AGGREGATE) => {
                let n = tab.t.key(d).prefix(f).and_then(|q| tab.aggs.iter().find(|g| g.conf.prefix == q)).map_or(0, |g| g.count());
                let _ = write!(o, ", aggregated ({n})");
                "local"
            }
            (_, PID_REDIST) => "sourced",
            _ => "sourced, local",
        };
        let _ = write!(o, ", {kind}");
        if a.has(attr::F_ATOMIC) {
            *o += ", atomic-aggregate";
        }
        if r.multi {
            *o += ", multipath";
        }
        // Our own AS is in front of what is sent.
        match self.rpki_state(inst, f, tab.t.key(d), &self.store.get(p.attr).attrs) {
            crate::rpki::VALID => *o += ", rpki validation-state: valid",
            crate::rpki::INVALID => *o += ", rpki validation-state: invalid",
            crate::rpki::NOT_FOUND => *o += ", rpki validation-state: not found",
            _ => {}
        }
        if r.best {
            let _ = write!(o, ", best ({})", r.reason);
        }
        o.push('\n');
        for (n, v) in [("Community", self.named(attr::comm_string(a))), ("Extended Community", attr::ecomm_string(a)), ("Large Community", self.named(attr::lcomm_string(a)))] {
            if !v.is_empty() {
                let _ = writeln!(o, "      {n}: {v}");
            }
        }
        if x.originator.is_some() || !x.cluster.is_empty() {
            let id = x.originator.map_or(String::new(), |g| format!("Originator: {}", Ipv4Addr::from(g)));
            let list = clusters(x.cluster.as_ref()).iter().map(|c| format!("{c} ")).collect::<String>();
            let _ = writeln!(o, "      {id}{}{}", if id.is_empty() || list.is_empty() { "" } else { ", " }, if list.is_empty() { list } else { format!("Cluster list: {list}") });
        }
        if let Some(v) = ls::attr_of(a) {
            *o += &crate::wire::ls::attr_text(v);
        }
        if a.label != 0 {
            let _ = writeln!(o, "      Remote label: {}", a.label >> 4);
        }
        if let Some((kind, label, id)) = pmsi(a) {
            let _ = writeln!(o, "      PMSI Tunnel Type: {kind}, label: {label}{}", id.map_or(String::new(), |i| format!(", ID: {i}")));
        }
        if let Some((_, s)) = attr::srv6_service(a) {
            // Reserved octet, SID information (1), length, reserved, SID.
            if let Some(sid) = s.get(5..21).and_then(|s| <[u8; 16]>::try_from(s).ok()) {
                let _ = writeln!(o, "      Remote SID: {}", std::net::Ipv6Addr::from(sid));
            }
        }
        if let Some(v) = x.overlay {
            let _ = writeln!(o, "      Overlay: VNI {}, router MAC {}", v.vni, nlri::octets(&v.router_mac));
        }
        if p.path_id != 0 && p.peer != LOCAL {
            let _ = writeln!(o, "      AddPath ID: RX {}", p.path_id);
        }
        if let Some(e) = tab.damp.get(&(d, p.peer, p.path_id)) {
            let now = self.now();
            let conf = self.peers.get(p.peer as usize).and_then(Option::as_ref).and_then(|s| self.damp_conf(p.peer, s.fam(f)));
            let _ = write!(o, "      Dampinfo: penalty {}, flapped {} times in {}", conf.map_or(e.penalty, |c| e.at(&c, now)) as u32, e.flaps, super::show::uptime((now - e.start) as u64));
            if let Some(c) = conf.filter(|_| p.flags & P_DAMPED != 0) {
                let _ = write!(o, ", reuse in {}", super::show::uptime(e.reuse_in(&c, now) as u64));
            }
            o.push('\n');
        }
        let _ = writeln!(o, "      Last update: {}", date(when((self.now() - p.time) as u64).0));
    }

    /// Where a leaked path came from: its table or route, and its VNI.
    fn imported_from(&self, inst: usize, f: Family, p: &Path) -> Option<(String, String)> {
        if p.peer != LOCAL || p.path_id < PID_IMPORT {
            return None;
        }
        let evpn = p.path_id >= PID_IMPORT_EVPN;
        let (j, from) = match evpn {
            true => (self.evpn.inst?, Family::Evpn),
            false if self.insts[inst].conf.vrf.is_none() => return None,
            false => (self.insts.iter().position(|x| x.conf.vrf.is_none())?, vpn::vpn_of(f)),
        };
        let t = self.insts[j].tabs[from as usize].as_ref()?;
        let d = (p.path_id - if evpn { PID_IMPORT_EVPN } else { PID_IMPORT }) & !(0x3f << vpn::NTH);
        if t.t.paths(d).is_empty() {
            return None;
        }
        let vni = self.store.get(p.attr).attrs.x().overlay.map_or(String::new(), |o| format!(", VNI {}", o.vni));
        Some((t.t.key(d).display(from), vni))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn detail_json(&self, inst: usize, f: Family, tab: &Tab, d: DestId, p: &Path, r: &Rank, a: &Attrs) -> Value {
        let x = a.x();
        let src = self.source(tab, d, p);
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.into(), v);
        };
        if f == Family::Evpn {
            if let Some(v) = evpn_vni(a) {
                put("vni", v.into());
            }
            if let Some(n) = evpn::Nlri::parse(&x.nlri).filter(|n| n.esi != [0; 10]) {
                put("esi", nlri::octets(&n.esi).into());
            }
        }
        if let Some((from, _)) = self.imported_from(inst, f, p) {
            put("importedFrom", from.into());
        }
        let segments: Vec<Value> = aspath::segments(&a.as_path)
            .map(|(t, s)| {
                let list: Vec<u32> = s.chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();
                json!({ "type": match t { 1 => "as-set", 2 => "as-sequence", 3 => "as-confed-sequence", _ => "as-confed-set" }, "list": list })
            })
            .collect();
        put("aspath", json!({ "string": if a.as_path.is_empty() { "Local".into() } else { self.path_text(a) }, "segments": segments, "length": aspath::length(&a.as_path) }));
        if let Some((n, id)) = x.aggregator {
            put("aggregatorAs", n.into());
            put("aggregatorId", Ipv4Addr::from(id).to_string().into());
        }
        let af = src.and_then(|s| s.af(f));
        if af.is_some_and(|a| a.rr_client) {
            put("rxedFromRrClient", true.into());
        }
        if af.is_some_and(|a| a.rs_client) {
            put("rxedFromRsClient", true.into());
        }
        put("origin", ORIGIN[a.origin.min(2) as usize].into());
        if a.has(attr::F_MED) {
            put("metric", a.med.into());
        }
        if a.has(attr::F_LOCAL_PREF) {
            put("locPrf", a.local_pref.into());
        }
        if let Some(v) = x.aigp {
            put("aigpMetric", v.into());
        }
        if a.weight != 0 {
            put("weight", a.weight.into());
        }
        if x.tag != 0 {
            put("tag", x.tag.into());
        }
        if let Some(v) = x.otc {
            put("otc", v.into());
        }
        put("valid", r.valid.into());
        for (k, on) in [
            ("dampened", p.flags & P_DAMPED != 0),
            ("stale", p.flags & P_STALE != 0),
            ("atomicAggregate", a.has(attr::F_ATOMIC)),
            ("multipath", r.multi),
            ("suppressed", r.suppressed),
            ("sourced", src.is_none() && p.path_id != PID_AGGREGATE),
            ("local", src.is_none() && p.path_id != PID_REDIST),
            ("aggregated", src.is_none() && p.path_id == PID_AGGREGATE),
        ] {
            if on {
                put(k, true.into());
            }
        }
        if src.is_none() && p.path_id == PID_AGGREGATE {
            if let Some(g) = tab.t.key(d).prefix(f).and_then(|q| tab.aggs.iter().find(|g| g.conf.prefix == q)) {
                put("aggregateCount", g.count().into());
            }
        }
        if r.best {
            put("bestpath", json!({ "overall": true, "selectionReason": r.reason }));
        }
        for (k, s, list) in [("community", self.named(attr::comm_string(a)), true), ("extendedCommunity", attr::ecomm_string(a), false), ("largeCommunity", self.named(attr::lcomm_string(a)), true)] {
            if !s.is_empty() {
                put(k, if list { json!({ "string": s, "list": s.split(' ').collect::<Vec<_>>() }) } else { json!({ "string": s }) });
            }
        }
        if let Some(g) = x.originator {
            put("originatorId", Ipv4Addr::from(g).to_string().into());
        }
        if !x.cluster.is_empty() {
            put("clusterList", json!({ "list": clusters(x.cluster.as_ref()) }));
        }
        if a.label != 0 {
            put("remoteLabel", (a.label >> 4).into());
        }
        if let Some((kind, label, id)) = pmsi(a) {
            put("pmsi", json!({ "tunnelType": kind, "label": label, "id": id.map(|i| i.to_string()) }));
        }
        if let Some(sid) = attr::srv6_sid(a) {
            put("remoteSid", std::net::Ipv6Addr::from(sid).to_string().into());
        }
        if let Some(v) = x.overlay {
            put("vni", v.vni.to_string().into());
            put("overlay", json!({ "vni": v.vni, "routerMac": nlri::octets(&v.router_mac) }));
        }
        if let Some(v) = ls::attr_of(a) {
            put("linkStateAttrs", crate::wire::ls::attr_json(v));
        }
        if p.path_id != 0 && p.peer != LOCAL {
            put("addpathRxId", p.path_id.into());
        }
        let (t, s) = when((self.now() - p.time) as u64);
        put("lastUpdate", json!({ "epoch": t, "string": date(t) }));
        put("lastUpdateStr", s.into());
        put("nexthops", self.hops_json(f, a, src, Some(r)));
        let mut peer = match src {
            Some(s) => json!({ "peerId": s.name(), "routerId": Ipv4Addr::from(s.remote_id).to_string(), "type": Self::internal(src) }),
            None => json!({ "peerId": "0.0.0.0", "routerId": self.insts[inst].router_id.to_string() }),
        };
        if let Some(h) = src.and_then(Peer::hostname) {
            peer["hostname"] = h.into();
        }
        put("peer", peer);
        m.into()
    }

    /// Neighbours that a destination is sent to.
    fn sent_to(&self, tab: &Tab, d: DestId) -> Vec<&Peer> {
        let mut v: Vec<&Peer> = vec![];
        for g in &tab.groups {
            let e = g.entries(d);
            for m in &g.members {
                if e.iter().any(|x| x.1.src != m.id) {
                    v.push(self.peer(m.id));
                }
            }
        }
        v.sort_by_cached_key(|p| (p.conf.addr, p.name()));
        v
    }

    /// One destination in full.
    pub(super) fn entry(&self, inst: usize, f: Family, tab: &Tab, d: DestId, ranks: &[Rank], want: Want<'_>, js: bool) -> Option<(String, Value)> {
        let shown = tab.t.paths(d).iter().zip(ranks).filter(|(p, _)| want(tab.t.key(d), d, p));
        self.entry_of(inst, f, tab, d, ranks, shown.map(|(p, r)| (*p, r, &self.store.get(p.attr).attrs)).collect(), js)
    }

    #[allow(clippy::too_many_arguments)]
    fn entry_of(&self, inst: usize, f: Family, tab: &Tab, d: DestId, ranks: &[Rank], list: Vec<Shown<'_>>, js: bool) -> Option<(String, Value)> {
        let k = tab.t.key(d);
        let paths = tab.t.paths(d);
        if list.is_empty() {
            return None;
        }
        if let (Family::V4Flowspec | Family::V6Flowspec, KeyRef::Raw(raw)) = (f, k) {
            let (mut o, mut v) = (String::new(), vec![]);
            for (p, r, a) in list {
                self.rule(&mut o, &mut v, f, raw, &p, r, a);
            }
            return Some((o, v.into()));
        }
        let known = paths.iter().filter(|p| p.flags & P_FILTERED == 0).count();
        let to = self.sent_to(tab, d);
        if js {
            let mut m = Map::new();
            m.insert("prefix".into(), if f == Family::Evpn { name_of(f, k) } else { k.display(f) }.into());
            if let Some(rd) = rd_of(f, k) {
                m.insert("rd".into(), rd.to_string().into());
            }
            if f == Family::Evpn {
                m.extend(evpn_fields(list[0].2, true));
            }
            if let (Family::LinkState, KeyRef::Raw(raw)) = (f, k) {
                m.insert("nlriStr".into(), k.display(f).into());
                m.extend(crate::wire::ls::Nlri::parse(raw).map(|n| ("nlri".into(), n.json())));
            }
            if !to.is_empty() {
                m.insert("advertisedTo".into(), to.into_iter().map(|p| (p.name(), {
                    let mut m = Map::new();
                    m.extend(p.hostname().map(|h| ("hostname".into(), h.into())));
                    m.extend(p.conf.group.as_ref().map(|g| ("peerGroup".into(), g.as_str().into())));
                    Value::from(m)
                })).collect::<Map<_, _>>().into());
            }
            m.insert("pathCount".into(), known.into());
            m.insert("multiPathCount".into(), ranks.iter().filter(|r| r.multi || r.best).count().into());
            m.insert("flags".into(), json!({ "bestPathExists": ranks.iter().any(|r| r.best) }));
            let v: Vec<Value> = list.iter().map(|(p, r, a)| self.detail_json(inst, f, tab, d, p, r, a)).collect();
            m.insert("paths".into(), if f == Family::Evpn { v.into_iter().map(|x| json!([x])).collect::<Vec<_>>().into() } else { v.into() });
            return Some((String::new(), m.into()));
        }
        let mut o = format!("BGP routing table entry for {}", k.display(f));
        if let (Family::LinkState, KeyRef::Raw(raw)) = (f, k) {
            // Length in bits, without the header.
            let _ = write!(o, "/{}\n{}", raw.len().saturating_sub(4) * 8, crate::wire::ls::Nlri::parse(raw).map_or(String::new(), |n| n.text()));
        } else {
            o.push('\n');
        }
        let _ = write!(o, "Paths: ({known} available, ");
        let _ = match ranks.iter().position(|r| r.best) {
            Some(b) => write!(o, "best #{}", b + 1),
            None => write!(o, "no best path"),
        };
        match &self.insts[inst].conf.vrf {
            _ if f == Family::Evpn || !ranks.iter().any(|r| r.best) => {}
            Some(v) => o += &format!(", vrf {v}"),
            None => o += ", table default",
        }
        if ranks.iter().any(|r| r.best && r.suppressed) {
            o += ", Advertisements suppressed by an aggregate.";
        }
        o += ")\n";
        if to.is_empty() {
            o += "  Not advertised to any peer\n";
        } else {
            let _ = writeln!(o, "  Advertised to peers:\n  {}", to.iter().map(|p| self.shown(p)).collect::<Vec<_>>().join(" "));
        }
        for (p, r, a) in list {
            self.detail(&mut o, inst, f, tab, d, &p, r, a);
        }
        Some((o, Value::Null))
    }

    /// One Flowspec rule.
    #[allow(clippy::too_many_arguments)]
    fn rule(&self, o: &mut String, js: &mut Vec<Value>, f: Family, raw: &[u8], p: &Path, r: &Rank, a: &Attrs) {
        let v6 = f == Family::V6Flowspec;
        let age = super::show::uptime(self.now().saturating_sub(p.time) as u64);
        let mut act = attr::ecomm_string(a);
        for t in flow::ipv6_targets(a) {
            let _ = write!(act, "{}{t}", if act.is_empty() { "" } else { " " });
        }
        let _ = writeln!(o, "BGP flowspec entry: (flags {:#x})", 0x400 | if r.valid { 0x10 } else { 0 } | if r.best { 8 } else { 0 });
        for (k, v) in flow::words(raw, v6, true) {
            let _ = writeln!(o, "\t{k} {v}");
        }
        js.push(flow::words(raw, v6, false).into_iter().map(|(k, v)| (k.to_string(), v.into())).collect::<Map<_, _>>().into());
        if !act.is_empty() {
            let _ = writeln!(o, "\t{act}");
            js.push(json!({ "ecomlist": act }));
            if a.has(attr::F_NEXTHOP) && a.nexthop.is_ipv6() == v6 && !a.nexthop.is_unspecified() {
                let _ = writeln!(o, "\tNLRI NH {}", scope::bare(a.nexthop));
            }
        }
        js.push(json!({ "time": age }));
        let _ = writeln!(o, "\treceived for {age:>8}\n\t{}installed in PBR", if r.best && self.flow_installed(f, raw, a) { "" } else { "not " });
        if p.flags & P_INFEASIBLE != 0 {
            o.push_str("\trefused by flowspec-validation\n");
        }
    }

    /// All routes that `want` accepts, in parts.
    pub(super) fn show_table(&self, inst: usize, f: Family, style: Style, js: bool, cur: &mut Option<Cursor>, want: Want<'_>) -> String {
        let i = &self.insts[inst];
        // What begins the JSON of a table.
        let bare = matches!(style, Style::Each | Style::Detail);
        let head = |version: u64| match f {
            Family::Evpn if bare => "{".into(),
            Family::Evpn => format!("{{ \"bgpTableVersion\": {version}, \"bgpLocalRouterId\": \"{}\", \"defaultLocPrf\": {}, \"localAS\": {},", i.router_id, i.conf.default_local_pref, i.conf.asn),
            _ => format!(
                "{{ \"vrfId\": {}, \"vrfName\": {}, \"tableVersion\": {version}, \"routerId\": \"{}\", \"defaultLocPrf\": {}, \"localAS\": {}, \"routes\": {{{}",
                i.vrf.0, json!(i.conf.vrf.as_deref().unwrap_or("default")), i.router_id, i.conf.default_local_pref, i.conf.asn, if rd_family(f) { "\"routeDistinguishers\": {" } else { "" }
            ),
        };
        let Some(tab) = i.tabs[f.table() as usize].as_ref() else {
            *cur = None;
            return match js {
                true if matches!(f, Family::V4Flowspec | Family::V6Flowspec) && style == Style::Detail => "[]\n".into(),
                true if f == Family::Evpn => head(0) + "\"numPrefix\": 0, \"numPaths\": 0, \"totalPrefix\": 0 }\n",
                true => head(0) + if rd_family(f) { "}" } else { "" } + "}, \"totalRoutes\": 0, \"totalPaths\": 0, \"numRoutes\": 0 }\n",
                false => "No BGP prefixes displayed, 0 exist\n".into(),
            };
        };
        let mut o = Cursor::paper(cur);
        // Rules in full: their own format, without a head.
        let detail = matches!(style, Style::Detail | Style::ReceivedDetail);
        let rules = detail && matches!(f, Family::V4Flowspec | Family::V6Flowspec);
        let mut c = cur.take().unwrap_or_else(|| {
            if rules {
                o += if js { "[" } else { "" };
            } else if !js {
                // Without routes there is no head for EVPN, so it waits for the first one.
                if f != Family::Evpn {
                    o = self.table_head(inst, f, tab.version, if detail { Style::Detail } else { style });
                }
            } else {
                o += &head(tab.version);
            }
            Cursor::new(&tab.t)
        });
        let refused = matches!(style, Style::Received | Style::ReceivedDetail);
        let attrs = |p: &Path| &self.store.get(if refused { self.store.raw(p.attr) } else { p.attr }).attrs;
        let want = |k: KeyRef<'_>, d: DestId, p: &Path| (refused || p.flags & P_FILTERED == 0) && want(k, d, p);
        let (mut ranks, mut name) = (vec![], String::new());
        let brief = js && self.brief && !rules;
        // The number of routes with a distinguisher, behind the last one.
        let rd_end = |c: &Cursor| format!("{}\"numRoutes\": {} }}", if c.first { "" } else { ", " }, c.shown - c.rd_from);
        let done = self.judge(inst, f.table(), tab, js || detail, |judge| {
            c.step(tab, |c, d| {
                let k = tab.t.key(d);
                if !tab.t.paths(d).iter().any(|p| want(k, d, p)) {
                    return;
                }
                judge(d, &mut ranks);
                if rd_family(f) && c.rd != rd_of(f, k).map(|r| r.0) {
                    let rd = rd_of(f, k).unwrap_or(RouteDist([0; 8]));
                    if !js {
                        if f == Family::Evpn && c.rd.is_none() {
                            o += &self.table_head(inst, f, tab.version, style);
                        }
                        let _ = writeln!(o, "Route Distinguisher: {rd}");
                    } else {
                        if c.rd.is_some() {
                            o += &if f == Family::Evpn { rd_end(c) } else { "}".into() };
                            o.push(',');
                        }
                        let _ = write!(o, "\n\"{rd}\": {{");
                        if f == Family::Evpn {
                            let _ = write!(o, "\"rd\": \"{rd}\",");
                        }
                    }
                    c.rd = Some(rd.0);
                    c.rd_from = c.shown;
                    c.first = true;
                }
                name.clear();
                match k {
                    KeyRef::Raw(_) => name = name_of(f, k),
                    _ => k.put(&mut name, f),
                }
                let flow = match k {
                    KeyRef::Raw(raw) if matches!(f, Family::V4Flowspec | Family::V6Flowspec) => Some(raw),
                    _ => None,
                };
                let sep = if std::mem::replace(&mut c.first, false) { "" } else { "," };
                if brief {
                    let n = tab.t.paths(d).iter().filter(|p| want(k, d, p)).count();
                    let _ = write!(o, "{sep}\n{}: {}", json!(flow.map_or(name.clone(), |r| format!("{name}/{}", r.len()))), brief_json(&ranks, n));
                    c.paths += n;
                    c.shown += 1;
                    return;
                }
                if detail {
                    let shown = tab.t.paths(d).iter().zip(&ranks).filter(|(p, _)| want(k, d, p)).map(|(p, r)| (*p, r, attrs(p)));
                    let Some((s, v)) = self.entry_of(inst, f, tab, d, &ranks, shown.collect(), js) else { return };
                    if js && flow.is_some() {
                        let _ = write!(o, "{sep}\n{v}");
                    } else if js {
                        let _ = write!(o, "{sep}\n{}: {v}", json!(name));
                    } else {
                        o += &s;
                    }
                    c.paths += tab.t.paths(d).iter().filter(|p| want(k, d, p)).count();
                    c.shown += 1;
                    return;
                }
                let mut list = vec![];
                for (n, (p, r)) in tab.t.paths(d).iter().zip(&ranks).filter(|(p, _)| want(k, d, p)).enumerate() {
                    let a = attrs(p);
                    let src = self.source(tab, d, p);
                    let rpki = self.rpki_state(inst, f, k, a);
                    c.paths += 1;
                    if js {
                        let mut v = self.short_json(inst, f, &name, p, r, a, src, rpki);
                        if let (Some(raw), Some(m)) = (flow, v.as_object_mut()) {
                            for k in ["nexthops", "prefix", "prefixLen", "network"] {
                                m.remove(k);
                            }
                            m.extend(flow::words(raw, f == Family::V6Flowspec, false).into_iter().map(|(k, v)| (k.into(), v.into())));
                        }
                        list.push(if f == Family::Evpn { json!([v]) } else { v });
                        continue;
                    }
                    match refused {
                        true => o.push_str(" *>"),
                        false => Self::status(&mut o, p, r, src.is_some_and(|s| s.kind == PeerKind::Ibgp), rpki),
                    }
                    // `show bgp l2vpn evpn route` has it all in each line.
                    let each = c.rd.filter(|_| style == Style::Each).map(|rd| format!("{name} RD {}", RouteDist(rd)));
                    let name = each.as_deref().unwrap_or(if n == 0 { &name[..] } else { "" });
                    match style {
                        Style::Tags | Style::Overlay => self.special(&mut o, style, name, a),
                        _ => self.short(&mut o, inst, f, name, a, src),
                    }
                }
                if js {
                    let list = Value::from(list);
                    let _ = match f {
                        Family::Evpn => {
                            let mut v = brief_json(&ranks, list.as_array().map_or(0, Vec::len));
                            v["prefix"] = name.as_str().into();
                            v["paths"] = list;
                            write!(o, "{sep}\n{}: {v}", json!(name))
                        }
                        _ => write!(o, "{sep}\n{}: {list}", json!(flow.map_or(name.clone(), |r| format!("{name}/{}", r.len())))),
                    };
                }
                c.shown += 1;
            })
        });
        if !done {
            *cur = Some(c);
            return o;
        }
        let (n, m, all) = (c.shown, c.paths, tab.t.path_count());
        if rules {
            let _ = match js {
                true => writeln!(o, "\n]"),
                false if m == 0 => Ok(()),
                false => writeln!(o, "\nDisplayed {m} flowspec entries"),
            };
            return o;
        }
        let _ = match (js, f) {
            (true, Family::Evpn) => {
                if c.rd.is_some() {
                    o += &rd_end(&c);
                    o.push(',');
                }
                let total = if bare { String::new() } else { format!(", \"totalPrefix\": {}", tab.t.len()) };
                writeln!(o, "\n\"numPrefix\": {n}, \"numPaths\": {m}{total} }}")
            }
            (true, _) => {
                if rd_family(f) {
                    o += if c.rd.is_some() { "}}" } else { "}" };
                }
                writeln!(o, "\n}}, \"totalRoutes\": {}, \"totalPaths\": {all}, \"numRoutes\": {n} }}", tab.t.len())
            }
            (_, Family::Evpn) if n == 0 => {
                writeln!(o, "No EVPN prefixes exist{}", if tab.t.len() == 0 { "" } else { " that match" })
            }
            (_, Family::Evpn) if matches!(style, Style::Tags | Style::Overlay) => writeln!(o, "\nDisplayed {n} out of {} total prefixes", tab.t.len()),
            (_, Family::Evpn) => writeln!(o, "\nDisplayed {n} prefixes ({m} paths)"),
            _ if refused && n == 0 => Ok(()),
            _ if refused => writeln!(o, "\nTotal number of prefixes {n}, total number of paths {m}"),
            _ => writeln!(o, "\nDisplayed {n} routes and {all} total paths"),
        };
        o
    }

    /// `show bgp A.B.C.D[/M]`, or a route by its name.
    pub(super) fn show_route(&self, inst: usize, f: Family, p: &str, js: bool, only: [&str; 2], rd: Option<RouteDist>) -> String {
        // A `network` that the RIB does not have is not in the table either.
        let i = &self.insts[inst];
        let waits = || p.parse::<Prefix>().is_ok_and(|q| i.conf.import_check && i.conf.af[f as usize].networks.iter().any(|n| n.prefix == q && !n.backdoor) && !i.rib_routes.contains_key(&q));
        let none = || match js {
            true => "{}\n".into(),
            false if waits() => format!("% Network not in table: 'network {p}' waits for this route in the RIB (bgp network import-check)\n"),
            false => "% Network not in table\n".into(),
        };
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_ref() else { return none() };
        // EVPN routes: for hosts and prefixes.
        let covers = |d: DestId| match f {
            Family::V4Flowspec | Family::V6Flowspec => None,
            Family::Evpn => tab.t.paths(d).first().and_then(|p| evpn::Nlri::parse(&self.store.get(p.attr).attrs.x().nlri)?.prefix()),
            _ => tab.t.key(d).prefix(f),
        };
        // Rules: with this destination or source.
        let rule = |d: DestId| match tab.t.key(d) {
            KeyRef::Raw(raw) => flow::parse(raw, f == Family::V6Flowspec).unwrap_or_default().into_iter().any(|x| match (x, p.parse::<Prefix>(), p.parse::<IpAddr>()) {
                (flow::Part::Prefix(_, x, _), _, Ok(a)) => x.addr == a,
                (flow::Part::Prefix(_, x, _), Ok(q), _) => x == q,
                _ => false,
            }),
            _ => false,
        };
        let ok = |d: DestId| tab.t.paths(d).iter().any(|p| p.flags & P_FILTERED == 0);
        let found: Vec<DestId> = match (p.parse::<Prefix>(), p.parse::<IpAddr>()) {
            (Ok(_), _) | (_, Ok(_)) if matches!(f, Family::V4Flowspec | Family::V6Flowspec) => tab.t.iter().filter(|&d| rule(d)).collect(),
            (Ok(q), _) if f.kind() == nlri::Kind::Raw => {
                let mut v: Vec<DestId> = tab.t.iter().filter(|&d| (p.contains('/') && covers(d) == Some(q) || !p.contains('/') && covers(d).is_some_and(|x| x.contains(&q))) && rd.is_none_or(|r| rd_of(f, tab.t.key(d)) == Some(r))).collect();
                v.sort_by_key(|&d| tab.t.key(d).to_key());
                v
            }
            (Ok(q), _) if p.contains('/') => tab.t.find_prefix(&q).into_iter().collect(),
            (_, Ok(a)) if f == Family::Evpn => tab.t.iter().filter(|&d| covers(d).is_some_and(|q| q.contains(&Prefix::host(a)))).collect(),
            (_, Ok(a)) => tab.t.lookup(a, if a.is_ipv4() { 32 } else { 128 }, ok).into_iter().collect(),
            (Err(e), _) if p.contains('/') && !p.contains('[') => return format!("% {e}\n"),
            _ => tab.t.iter().filter(|&d| tab.t.key(d).display(f) == p).collect(),
        };
        let mut out = vec![];
        let mut o = String::new();
        let mut ranks = vec![];
        self.judge(inst, f.table(), tab, true, |judge| {
            for d in found {
                judge(d, &mut ranks);
                let state = |p: &Path| self.rpki_state(inst, f, tab.t.key(d), &self.store.get(p.attr).attrs);
                let shown: Vec<bool> = tab.t.paths(d).iter().zip(&ranks).map(|(p, r)| p.flags & P_FILTERED == 0 && match only[0] {
                    "bestpath" => r.best,
                    "multipath" => r.best || p.flags & P_MULTIPATH != 0,
                    _ => true,
                } && match only[1] {
                    "valid" => state(p) == 1,
                    "notfound" => state(p) == 2,
                    "invalid" => state(p) == 3,
                    _ => true,
                }).collect();
                let paths = tab.t.paths(d);
                let want = |_: KeyRef<'_>, _: DestId, p: &Path| paths.iter().position(|q| q == p).is_some_and(|i| shown[i]);
                if let Some((s, v)) = self.entry(inst, f, tab, d, &ranks, &want, js) {
                    o += &s;
                    out.push(v);
                }
            }
        });
        match (js, out.len()) {
            (_, 0) => none(),
            (true, _) if matches!(f, Family::V4Flowspec | Family::V6Flowspec) => {
                let all: Vec<Value> = out.into_iter().flat_map(|v| if let Value::Array(v) = v { v } else { vec![] }).collect();
                serde_json::to_string_pretty(&json!({ "paths": all })).unwrap() + "\n"
            }
            (false, _) => o,
            (true, 1) => serde_json::to_string_pretty(&out[0]).unwrap() + "\n",
            _ => serde_json::to_string_pretty(&out).unwrap() + "\n",
        }
    }

    /// What a neighbour gets, as it is after all policies and settings; `only`: of this prefix.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn show_advertised(&self, inst: usize, f: Family, id: PeerId, only: Option<Prefix>, detail: bool, js: bool, cur: &mut Option<Cursor>, want: &dyn Fn(KeyRef<'_>, &Attrs) -> bool) -> String {
        let tab = self.insts[inst].tabs[f.table() as usize].as_ref();
        let group = tab.and_then(|t| Some((t, t.groups.iter().find(|g| g.members.iter().any(|m| m.id == id))?)));
        let Some((tab, g)) = group else {
            return match (cur.take(), js) {
                // The session has ended since the last part.
                (Some(_), _) => "% Nothing is advertised to this neighbor any more\n".into(),
                (_, true) => "{}\n".into(),
                _ => String::new(),
            };
        };
        let i = &self.insts[inst];
        let mut o = Cursor::paper(cur);
        let mut c = cur.take().unwrap_or_else(|| {
            if js {
                let _ = write!(o, "{{ \"bgpTableVersion\": {}, \"bgpLocalRouterId\": \"{}\", \"defaultLocPrf\": {}, \"localAS\": {}, \"advertisedRoutes\": {{", tab.version, i.router_id, i.conf.default_local_pref, i.conf.asn);
            } else {
                o = self.table_head(inst, f, tab.version, if detail { Style::Detail } else { Style::Short });
            }
            Cursor::new(&tab.t)
        });
        let v = self.view(inst, f.table(), tab);
        // Sent, but no longer in the table, or a default route that is not in it.
        let gone = Rank { best: false, valid: true, reason: "", metric: 0, suppressed: false, multi: false };
        let mut ranks = vec![];
        let done = self.judge(inst, f.table(), tab, detail || self.brief, |judge| c.step(tab, |c, d| {
            let k = tab.t.key(d);
            if only.is_some_and(|q| k.prefix(f) != Some(q)) {
                return;
            }
            let sent = |(_, e): (u32, export::Entry)| Some((e, v.export(g, &g.p, d, e).filter(|a| want(k, a))?));
            let sent: Vec<(export::Entry, Attrs)> = g.entries(d).into_iter().filter(|x| x.1.src != id).filter_map(sent).collect();
            if sent.is_empty() {
                return;
            }
            c.shown += 1;
            c.paths += sent.len();
            let name = name_of(f, k);
            if rd_family(f) && c.rd != rd_of(f, k).map(|r| r.0) {
                let rd = RouteDist(rd_of(f, k).map(|r| r.0).unwrap_or_default());
                let _ = match js {
                    true => write!(o, "{}\n\"{rd}\": {{ \"rd\": \"{rd}\"", if c.rd.is_some() { "}," } else { "" }),
                    false => writeln!(o, "Route Distinguisher: {rd}"),
                };
                c.rd = Some(rd.0);
                c.first = false;
            }
            let sep = if std::mem::replace(&mut c.first, false) { "" } else { "," };
            if js && self.brief {
                judge(d, &mut ranks);
                let _ = write!(o, "{sep}\n{}: {}", json!(name), brief_json(&ranks, sent.len()));
                return;
            }
            if detail {
                judge(d, &mut ranks);
                let paths = tab.t.paths(d);
                let shown = sent.iter().map(|(e, a)| match paths.iter().position(|p| (p.peer, p.attr) == (e.src, e.attr)) {
                    Some(n) => (paths[n], &ranks[n], a),
                    None => (Path { attr: e.attr, path_id: 0, peer: e.src, flags: 0, time: self.now() }, &gone, a),
                });
                let Some((s, v)) = self.entry_of(inst, f, tab, d, &ranks, shown.collect(), js) else { return };
                o += &s;
                if js {
                    let _ = write!(o, "{sep}\n{}: {v}", json!(name));
                }
                return;
            }
            if js {
                let a = &sent[0].1;
                let mut m = json!({ "network": name, "nextHop": nexthop(f, a).to_string(), "weight": a.weight, "path": self.path_text(a), "origin": ORIGIN[a.origin.min(2) as usize], "valid": true, "best": true });
                if let (Family::Evpn, Some(m)) = (f, m.as_object_mut()) {
                    m.extend(evpn_fields(a, false));
                }
                if let Some((q, l)) = name.rsplit_once('/').filter(|_| f != Family::Evpn) {
                    m["addrPrefix"] = q.into();
                    m["prefixLen"] = l.parse::<u8>().unwrap_or(0).into();
                }
                if a.has(attr::F_MED) {
                    m["metric"] = a.med.into();
                }
                if a.has(attr::F_LOCAL_PREF) {
                    m["locPrf"] = a.local_pref.into();
                }
                let _ = write!(o, "{sep}\n{}: {m}", json!(name));
                return;
            }
            for (n, (e, a)) in sent.iter().enumerate() {
                let from = self.peers[e.src as usize].as_ref();
                o.push_str(if from.is_some_and(|p| p.kind == PeerKind::Ibgp) { " *>i" } else { " *> " });
                self.short(&mut o, inst, f, if n == 0 { &name } else { "" }, a, from);
            }
        }));
        if !done {
            *cur = Some(c);
            return o;
        }
        if !js && only.is_some() && c.paths == 0 {
            o += "Network not in table\n";
        }
        let _ = if js {
            o += if c.rd.is_some() { "\n}" } else { "" };
            writeln!(o, "\n}}, \"totalPrefixCounter\": {}, \"filteredPrefixCounter\": 0, \"totalPathsCount\": {} }}", c.shown, c.paths)
        } else {
            writeln!(o, "\nTotal number of prefixes {}, total number of paths {}", c.shown, c.paths)
        };
        o
    }
}

/// The next hop. Our own IPv6 routes have none yet.
fn nexthop(f: Family, a: &Attrs) -> IpAddr {
    match f.afi_safi().0 == 2 && a.nexthop == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
        true => Ipv6Addr::UNSPECIFIED.into(),
        false => scope::bare(a.nexthop),
    }
}

/// How packets for all hosts reach the sender of an EVPN route: kind of tunnel, label or VNI, and
/// the end of the tunnel (RFC 6514, section 5).
fn pmsi(a: &Attrs) -> Option<(&'static str, u32, Option<IpAddr>)> {
    let t = a.other(attr::PMSI_TUNNEL)?;
    let (kind, l) = (*t.get(1)?, t.get(2..5)?);
    let label = u32::from_be_bytes([0, l[0], l[1], l[2]]);
    // With VXLAN all bits are the VNI.
    let label = if attr::tunnel_type(a) == crate::policy::Dataplane::Mpls { label >> 4 } else { label };
    let id = match t.len() - 5 {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(&t[5..]).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(&t[5..]).ok()?)),
        _ => None,
    };
    let kind = match kind {
        0 => "No info",
        1 => "RSVP-TE P2MP",
        2 => "mLDP P2MP",
        3 => "PIM-SSM",
        4 => "PIM-SM",
        5 => "PIM-BIDIR",
        6 => "Ingress Replication",
        7 => "mLDP MP2MP",
        _ => "Unknown",
    };
    Some((kind, label, id))
}

/// How many paths there are, and of these in use, for `json brief`.
fn brief_json(ranks: &[Rank], paths: usize) -> Value {
    let multi = ranks.iter().filter(|r| r.multi || r.best).count();
    json!({ "pathCount": paths, "multiPathCount": multi, "flags": { "bestPathExists": ranks.iter().any(|r| r.best) } })
}

/// Are routes of this family shown by route distinguisher?
pub(super) fn rd_family(f: Family) -> bool {
    f.vpn() || f == Family::Evpn
}

fn clusters(b: &[u8]) -> Vec<String> {
    b.chunks_exact(4).map(|c| Ipv4Addr::from(<[u8; 4]>::try_from(c).unwrap()).to_string()).collect()
}

/// VNIs of an EVPN route.
pub(super) fn evpn_vni(a: &Attrs) -> Option<String> {
    match evpn::Nlri::parse(&a.x().nlri)?.kind {
        evpn::Kind::Host { vni, l3: 0, .. } | evpn::Kind::Prefix { vni, .. } => Some(vni.to_string()),
        evpn::Kind::Host { vni, l3, .. } => Some(format!("{vni}/{l3}")),
        evpn::Kind::Ead { label } if label != 0 => Some(label.to_string()),
        _ => pmsi(a).filter(|p| p.1 != 0).map(|p| p.1.to_string()),
    }
}

/// Parts of the name of an EVPN route.
pub(super) fn evpn_fields(a: &Attrs, full: bool) -> Map<String, Value> {
    let mut m = Map::new();
    let Some(n) = evpn::Nlri::parse(&a.x().nlri) else { return m };
    let mut put = |k: &str, v: Value| {
        m.insert(k.into(), v);
    };
    let bits = |a: &IpAddr| if a.is_ipv4() { 32 } else { 128 };
    put("routeType", match n.kind { evpn::Kind::Ead { .. } => 1, evpn::Kind::Host { .. } => 2, evpn::Kind::Flood { .. } => 3, evpn::Kind::Es { .. } => 4, evpn::Kind::Prefix { .. } => 5 }.into());
    if !matches!(n.kind, evpn::Kind::Es { .. }) {
        put("ethTag", n.tag.into());
    }
    if n.esi != [0; 10] && !full || matches!(n.kind, evpn::Kind::Ead { .. } | evpn::Kind::Es { .. }) {
        put("esi", nlri::octets(&n.esi).into());
    }
    match n.kind {
        evpn::Kind::Host { mac, ip, .. } => {
            put("macLen", 48.into());
            put("mac", nlri::octets(&mac).into());
            if let Some(ip) = ip {
                put("ipLen", bits(&ip).into());
                put("ip", ip.to_string().into());
            }
        }
        evpn::Kind::Flood { ip } | evpn::Kind::Es { ip } => {
            put("ipLen", bits(&ip).into());
            put("ip", ip.to_string().into());
        }
        evpn::Kind::Prefix { prefix, gateway, .. } => {
            put("ipLen", prefix.len.into());
            put("ip", prefix.addr.to_string().into());
            if let Some(g) = gateway {
                put("gatewayIp", g.to_string().into());
            }
        }
        _ => {}
    }
    m
}
