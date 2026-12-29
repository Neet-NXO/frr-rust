//! Prefix lists, AS-path lists, community lists and route maps.

use crate::blob::Blob;
use crate::config::PeerAf;
use crate::wire::attr::{self, Attrs};
use crate::wire::aspath;
use crate::wire::nlri::{self, Family, KeyRef, Prefix, RouteDist};
use find::{ByPrefix, ByValue, Expressions, Map, Plan};
use regex::Regex;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

mod find;

#[derive(Clone, Debug)]
pub struct PrefixRule {
    pub permit: bool,
    pub prefix: Prefix,
    pub ge: u8,
    pub le: u8,
    /// `any`: matches every prefix of either family.
    pub any: bool,
    /// Access lists only: address, and netmask if there is one, instead of a prefix.
    pub wild: Option<Box<(Wild, Option<Wild>)>>,
}

/// An address, and the bits of it that do not matter.
#[derive(Clone, Copy, Debug)]
pub struct Wild(pub IpAddr, pub IpAddr);

fn bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => a.into(),
    }
}

impl Wild {
    /// `any`, `host A` or `A WILDCARD`, and what follows.
    pub fn parse<'a, 'b>(v6: bool, w: &'a [&'b str]) -> Result<(Wild, &'a [&'b str]), String> {
        let addr = |s: &str| s.parse::<IpAddr>().ok().filter(|a| a.is_ipv6() == v6).ok_or(format!("invalid address '{s}'"));
        let zero: IpAddr = if v6 { std::net::Ipv6Addr::UNSPECIFIED.into() } else { std::net::Ipv4Addr::UNSPECIFIED.into() };
        let ones: IpAddr = if v6 { std::net::Ipv6Addr::from(!0u128).into() } else { std::net::Ipv4Addr::BROADCAST.into() };
        Ok(match w {
            ["any", rest @ ..] => (Wild(zero, ones), rest),
            ["host", a, rest @ ..] => (Wild(addr(a)?, zero), rest),
            [a, m, rest @ ..] => (Wild(addr(a)?, addr(m)?), rest),
            _ => return Err("address missing".into()),
        })
    }
    fn matches(&self, a: u128) -> bool {
        (a ^ bits(self.0)) & !bits(self.1) == 0
    }
}

impl PrefixRule {
    fn matches(&self, p: &Prefix) -> bool {
        if let Some(w) = &self.wild {
            let max = if p.addr.is_ipv4() { 32 } else { 128 };
            let mask = if p.len == 0 { 0 } else { (!0u128 >> (128 - p.len)) << (max - p.len) };
            return w.0 .0.is_ipv4() == p.addr.is_ipv4() && w.0.matches(bits(p.addr)) && w.1.is_none_or(|m| m.matches(mask));
        }
        self.any || (p.len >= self.ge && p.len <= self.le && self.prefix.contains(p))
    }
}

/// What comes after an entry of a route map.
enum Step {
    /// It is not about such routes.
    Skip,
    NoMatch,
    /// Nothing more; is the route permitted?
    End(bool),
    /// It matched. Go on with the entries that have at least this number.
    On(u32),
}

/// Rules by sequence number; the implicit end is deny.
#[derive(Clone, Default)]
pub struct PrefixList {
    rules: BTreeMap<u32, PrefixRule>,
    /// Made when a list that is not short is used for the first time.
    index: OnceLock<PrefixIndex>,
}

/// Where the rules are that can match a prefix.
#[derive(Clone)]
struct PrefixIndex {
    by_prefix: ByPrefix,
    /// `any` and those with wildcards.
    others: Vec<u32>,
}

/// Up to here, going through the rules is as fast.
const SHORT_LIST: usize = 8;

impl std::fmt::Debug for PrefixList {
    // `Changes::between` compares this text.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.rules.fmt(f)
    }
}

impl PrefixList {
    pub fn rules(&self) -> &BTreeMap<u32, PrefixRule> {
        &self.rules
    }
    pub fn rules_mut(&mut self) -> &mut BTreeMap<u32, PrefixRule> {
        self.index.take();
        &mut self.rules
    }
    /// A list without rules, which has only a description, permits everything.
    pub fn permits(&self, p: &Prefix) -> bool {
        self.rules.is_empty() || self.first(p)
    }
    fn first(&self, p: &Prefix) -> bool {
        if self.rules.len() <= SHORT_LIST {
            return self.rules.values().find(|r| r.matches(p)).is_some_and(|r| r.permit);
        }
        let ix = self.index.get_or_init(|| {
            let by_itself = |r: &PrefixRule| !r.any && r.wild.is_none();
            PrefixIndex {
                by_prefix: ByPrefix::new(self.rules.iter().filter(|r| by_itself(r.1)).map(|(seq, r)| (r.prefix.addr, r.prefix.len, *seq))),
                others: self.rules.iter().filter(|r| !by_itself(r.1)).map(|r| *r.0).collect(),
            }
        });
        let matches = |seq: u32| self.rules[&seq].matches(p);
        let other = ix.others.iter().copied().find(|n| matches(*n));
        ix.by_prefix.first(p.addr, p.len, other, matches).is_some_and(|seq| self.rules[&seq].permit)
    }
}

/// Rules by sequence number: permit or deny, and what they match.
pub type Rules<T> = BTreeMap<u32, (bool, T)>;

/// Rules, and what finds the first of them that matches. This is made when it is needed.
#[derive(Clone)]
pub struct Indexed<T, I> {
    rules: Rules<T>,
    index: OnceLock<I>,
}

impl<T, I> Default for Indexed<T, I> {
    fn default() -> Self {
        Indexed { rules: Rules::new(), index: OnceLock::new() }
    }
}
impl<T: std::fmt::Debug, I> std::fmt::Debug for Indexed<T, I> {
    // `Changes::between` compares this text.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.rules.fmt(f)
    }
}
impl<T, I> Indexed<T, I> {
    pub fn rules(&self) -> &Rules<T> {
        &self.rules
    }
    pub fn rules_mut(&mut self) -> &mut Rules<T> {
        self.index.take();
        &mut self.rules
    }
    fn permits(&self, n: u32) -> bool {
        self.rules[&n].0
    }
}

pub type RegexList = Indexed<Regex, Expressions>;

impl RegexList {
    /// The first rule that matches.
    fn first(&self, s: &str) -> Option<u32> {
        self.index.get_or_init(|| Expressions::new(self.rules.iter().map(|(n, r)| (*n, &r.1)))).first(s)
    }
    pub fn permits_text(&self, s: &str) -> bool {
        self.first(s).is_some_and(|n| self.permits(n))
    }
}

/// Of a standard community list: the communities of each rule.
pub type ValueList = Indexed<Vec<Vec<u8>>, ByValue>;

impl ValueList {
    fn first(&self, b: &[u8], fits: impl Fn(&Vec<Vec<u8>>) -> bool) -> bool {
        if self.rules.len() <= SHORT_LIST {
            return self.rules.values().find(|r| fits(&r.1)).is_some_and(|r| r.0);
        }
        self.index().first(b, self.width(), |n| fits(&self.rules[&n].1)).is_some_and(|n| self.permits(n))
    }
    /// The first rule that has this community.
    fn permits_one(&self, one: &[u8]) -> bool {
        if self.rules.len() <= SHORT_LIST || one.len() != self.width() || find::is_wild(one) {
            return self.rules.values().find(|(_, v)| v.iter().any(|x| x[..] == *one)).is_some_and(|r| r.0);
        }
        // Rules that name all communities are not in the index.
        let others = self.index().others().iter().copied().find(|n| self.rules[n].1.iter().any(|x| x[..] == *one));
        self.index().with(one).into_iter().chain(others).min().is_some_and(|n| self.permits(n))
    }
    fn index(&self) -> &ByValue {
        self.index.get_or_init(|| ByValue::new(self.rules.iter().map(|(n, r)| (*n, &r.1))))
    }
    /// Octets of a community.
    fn width(&self) -> usize {
        self.rules.values().find_map(|r| r.1.first()).map_or(4, Vec::len)
    }
}

/// Translate a Cisco-style regular expression (`_` is a delimiter).
pub fn cisco_regex(s: &str) -> Result<Regex, String> {
    Regex::new(&s.replace('_', "(?:^|[,{}() ]|$)")).map_err(|e| format!("bad regular expression '{s}': {e}"))
}

/// Community list. Values are packed with the width of the community type
/// (4, 8 or 12 octets); expanded lists match the textual form.
#[derive(Clone, Debug)]
pub enum CommList {
    Standard(ValueList),
    Expanded(RegexList),
}

impl CommList {
    fn contains(b: &[u8], v: &[u8]) -> bool {
        b.chunks_exact(v.len()).any(|c| c == v)
    }
    /// `text`: whether the communities as text are permitted by such a list.
    pub fn permits(&self, b: &[u8], text: impl FnOnce(&RegexList) -> bool, exact: bool, any: bool) -> bool {
        match self {
            CommList::Standard(l) => l.first(b, |vals| {
                let hit = |v: &Vec<u8>| Self::contains(b, v) || find::is_wild(v);
                if exact {
                    b.len() == vals.iter().map(|v| v.len()).sum::<usize>() && vals.iter().all(hit)
                } else if any {
                    vals.iter().any(hit)
                } else {
                    vals.iter().all(hit)
                }
            }),
            CommList::Expanded(r) => text(r),
        }
    }
    /// Used by `set comm-list X delete`: is this single community permitted?
    fn permits_one(&self, one: &[u8], text: String) -> bool {
        match self {
            CommList::Standard(l) => l.permits_one(one),
            CommList::Expanded(r) => r.permits_text(&text),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Match {
    /// Prefix list by name; true = IPv6 list.
    PrefixList(bool, String),
    PrefixLen(bool, u8),
    /// Of the route to it, for the RIB. Here a next hop is an address, so it has all bits.
    NextHopLen(bool, u8),
    NextHopList(bool, String),
    NextHop(IpAddr),
    AsPath(String),
    Community(String, bool, bool),
    LargeCommunity(String, bool, bool),
    ExtCommunity(String, bool, bool),
    Metric(u32),
    LocalPref(u32),
    Origin(u8),
    Peer(IpAddr),
    PeerLocal,
    Tag(u32),
    Rpki(u8),
    SourceProto(String),
    EvpnType(u8),
    Probability(u8),
    /// Hops in the AS path.
    AsPathCount(u32),
    /// At most this many communities.
    CommunityLimit(usize),
    ExtCommunityLimit(usize),
    /// RPKI state received as a community (RFC 8097).
    RpkiCommunity(u8),
    Dataplane(Dataplane),
    Alias(String),
    EvpnDefault,
    EvpnRd(RouteDist),
    EvpnVni(u32),
    /// Address of the neighbour in a prefix list; true = IPv6.
    RouteSource(bool, String),
    Mac(String),
    /// Interface or peer group of the neighbour.
    PeerName(String),
    SrcPeer(IpAddr),
    SrcPeerName(String),
    SourceVrf(String),
    /// No next hop: a blackhole route.
    Blackhole(bool),
    Interface(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dataplane {
    Mpls,
    Srv6,
    Vxlan,
}

/// A number, or a value that belongs to the route.
#[derive(Clone, Copy, Debug)]
pub enum Metric {
    Num(Arith),
    Rtt(Arith),
    Igp,
    Aigp,
}

impl Metric {
    pub fn parse(v: &str) -> Option<Metric> {
        Some(match v {
            "igp" => Metric::Igp,
            "aigp" => Metric::Aigp,
            "rtt" => Metric::Rtt(Arith::Set(0)),
            "+rtt" => Metric::Rtt(Arith::Add(0)),
            "-rtt" => Metric::Rtt(Arith::Sub(0)),
            v => Metric::Num(Arith::parse(v)?),
        })
    }

    fn apply(&self, old: u32, a: &Attrs, c: &RmCtx) -> u32 {
        match self {
            Metric::Num(n) => n.apply(old),
            Metric::Rtt(Arith::Add(_)) => old.saturating_add(c.rtt),
            Metric::Rtt(Arith::Sub(_)) => old.saturating_sub(c.rtt),
            Metric::Rtt(_) => c.rtt,
            Metric::Igp => c.igp_metric,
            Metric::Aigp => a.x().aigp.unwrap_or(0).min(u32::MAX as u64) as u32,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum LinkBw {
    /// Mbit/s
    Value(u64),
    Cumulative,
    NumMultipaths,
}

/// ASNs to change in an AS path.
#[derive(Clone, Debug)]
pub enum Which {
    All,
    These(Vec<u32>),
    /// Those that match an AS path list.
    List(String),
}

impl Which {
    fn hit(&self, p: &Policies, asn: u32) -> bool {
        match self {
            Which::All => true,
            Which::These(v) => v.contains(&asn),
            Which::List(l) => p.as_path_lists.get(l).is_some_and(|l| l.first(&asn.to_string()).is_some()),
        }
    }
}

/// `=`, `+` or `-` of a number.
#[derive(Clone, Copy, Debug)]
pub enum Arith {
    Set(u32),
    Add(u32),
    Sub(u32),
}

impl Arith {
    pub fn parse(s: &str) -> Option<Arith> {
        Some(match s.as_bytes().first()? {
            b'+' => Arith::Add(s[1..].parse().ok()?),
            b'-' => Arith::Sub(s[1..].parse().ok()?),
            _ => Arith::Set(s.parse().ok()?),
        })
    }
    fn apply(self, v: u32) -> u32 {
        match self {
            Arith::Set(n) => n,
            Arith::Add(n) => v.saturating_add(n),
            Arith::Sub(n) => v.saturating_sub(n),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Set {
    Prepend(Vec<u32>),
    PrependLast(usize),
    Exclude(Which),
    /// By the given AS, or else the local one.
    Replace(Which, Option<u32>),
    Community(Vec<u32>, bool),
    CommunityNone,
    CommListDelete(String),
    LargeCommunity(Vec<[u8; 12]>, bool),
    LargeCommunityNone,
    LargeCommListDelete(String),
    /// Subtype and values, added to the existing ones. Only a link bandwidth
    /// (subtype 4) replaces what is there.
    ExtCommunity(u8, Vec<[u8; 8]>),
    ExtCommunityNone,
    ExtCommListDelete(String),
    /// Bandwidth, and whether it is non-transitive.
    Bandwidth(LinkBw, bool),
    LocalPref(Metric),
    Metric(Metric),
    Origin(u8),
    Weight(u32),
    Tag(u32),
    NextHop(IpAddr),
    NextHopLl([u8; 16]),
    NextHopPeer,
    NextHopUnchanged,
    Originator([u8; 4]),
    Atomic,
    Aggregator(u32, [u8; 4]),
    Aigp(u64),
    AigpIgp,
    Distance(u8),
    PreferGlobal,
    LabelIndex(u32),
    /// Install in this kernel table.
    Table(u32),
    Color(u32),
    VpnNextHop(IpAddr),
    EvpnGateway(IpAddr),
    /// Resolve VPN next hops through GRE tunnels.
    AcceptGre,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Flow {
    #[default]
    Exit,
    Next,
    Goto(u32),
}

#[derive(Clone, Debug, Default)]
pub struct RmEntry {
    pub permit: bool,
    pub matches: Vec<Match>,
    pub sets: Vec<Set>,
    pub call: Option<String>,
    pub flow: Flow,
}

/// Entries by sequence number.
#[derive(Clone, Default)]
pub struct RouteMap {
    entries: BTreeMap<u32, RmEntry>,
    /// None if it is not worth it.
    plan: Option<Plan>,
}

impl std::fmt::Debug for RouteMap {
    // `Changes::between` compares this text.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.entries.fmt(f)
    }
}
impl std::ops::Deref for RouteMap {
    type Target = BTreeMap<u32, RmEntry>;
    fn deref(&self) -> &BTreeMap<u32, RmEntry> {
        &self.entries
    }
}
impl RouteMap {
    pub fn insert(&mut self, seq: u32, e: RmEntry) {
        self.plan = None;
        self.entries.insert(seq, e);
    }
}

#[derive(Clone, Debug, Default)]
pub struct Policies {
    /// For IPv4 and IPv6. Access lists are stored as prefix lists under "acl:<name>".
    pub prefix_lists: [Map<String, PrefixList>; 2],
    pub as_path_lists: Map<String, RegexList>,
    pub comm_lists: Map<String, CommList>,
    pub lcomm_lists: Map<String, CommList>,
    pub ecomm_lists: Map<String, CommList>,
    pub route_maps: Map<String, RouteMap>,
    /// (permit, address, mask)
    pub mac_lists: Map<String, Rules<([u8; 6], [u8; 6])>>,
    /// Alias to the communities it stands for, as text.
    pub aliases: Map<String, Vec<String>>,
}

/// Which policies differ between two configurations. A route map counts as
/// changed when a list or route map it refers to has changed.
#[derive(Default, Debug, PartialEq)]
pub struct Changes {
    prefix_lists: HashSet<String>,
    as_path_lists: HashSet<String>,
    route_maps: HashSet<String>,
}

impl Changes {
    pub fn between(old: &Policies, new: &Policies) -> Changes {
        fn diff<K: Clone + Eq + std::hash::Hash, V: std::fmt::Debug>(a: &Map<K, V>, b: &Map<K, V>) -> HashSet<K> {
            let text = |v: Option<&V>| v.map(|v| format!("{v:?}"));
            a.keys().chain(b.keys()).filter(|k| text(a.get(k)) != text(b.get(k))).cloned().collect()
        }
        let pl = [0, 1].map(|v6| diff(&old.prefix_lists[v6], &new.prefix_lists[v6]));
        let comm = diff(&old.comm_lists, &new.comm_lists);
        let lcomm = diff(&old.lcomm_lists, &new.lcomm_lists);
        let ecomm = diff(&old.ecomm_lists, &new.ecomm_lists);
        let paths = diff(&old.as_path_lists, &new.as_path_lists);
        let macs = diff(&old.mac_lists, &new.mac_lists);
        let alias = diff(&old.aliases, &new.aliases);
        let mut maps = diff(&old.route_maps, &new.route_maps);
        loop {
            let hit = |e: &RmEntry| {
                e.call.as_ref().is_some_and(|c| maps.contains(c))
                    || e.matches.iter().any(|m| match m {
                        Match::PrefixList(v6, n) | Match::NextHopList(v6, n) | Match::RouteSource(v6, n) => pl[*v6 as usize].contains(n),
                        Match::AsPath(n) => paths.contains(n),
                        Match::Community(n, ..) => comm.contains(n),
                        Match::LargeCommunity(n, ..) => lcomm.contains(n),
                        Match::ExtCommunity(n, ..) => ecomm.contains(n),
                        Match::Mac(n) => macs.contains(n),
                        Match::Alias(n) => alias.contains(n),
                        _ => false,
                    })
                    || e.sets.iter().any(|s| match s {
                        Set::CommListDelete(n) => comm.contains(n),
                        Set::LargeCommListDelete(n) => lcomm.contains(n),
                        Set::ExtCommListDelete(n) => ecomm.contains(n),
                        Set::Exclude(Which::List(n)) | Set::Replace(Which::List(n), _) => paths.contains(n),
                        _ => false,
                    })
            };
            let more: Vec<String> = new
                .route_maps
                .iter()
                .filter(|(n, m)| !maps.contains(*n) && m.values().any(hit))
                .map(|(n, _)| n.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            maps.extend(more);
        }
        Changes { prefix_lists: pl.into_iter().flatten().collect(), as_path_lists: paths, route_maps: maps }
    }

    fn any(&self, maps: &[&Option<String>], prefix: &[&Option<String>], paths: &Option<String>) -> bool {
        let has = |s: &HashSet<String>, n: &Option<String>| n.as_ref().is_some_and(|n| s.contains(n));
        maps.iter().any(|m| has(&self.route_maps, m))
            || prefix.iter().any(|m| has(&self.prefix_lists, m))
            || has(&self.as_path_lists, paths)
    }
    pub fn map(&self, name: &Option<String>) -> bool {
        name.as_ref().is_some_and(|n| self.route_maps.contains(n))
    }
    pub fn inbound(&self, a: &PeerAf) -> bool {
        self.any(&[&a.rmap_in, &a.allowas_map], &[&a.plist_in, &a.dlist_in], &a.flist_in)
    }
    pub fn outbound(&self, a: &PeerAf) -> bool {
        self.any(&[&a.rmap_out, &a.unsuppress, &a.default_originate], &[&a.plist_out, &a.dlist_out], &a.flist_out)
            || a.advertise.as_ref().is_some_and(|m| self.route_maps.contains(&m.map) || self.route_maps.contains(&m.cond))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NhMode {
    /// Leave the decision to the neighbour configuration.
    #[default]
    Default,
    /// The route map chose the next hop in the attributes.
    Explicit,
    PeerAddress,
    Unchanged,
}

/// How a neighbour can be referred to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerNames {
    pub addr: IpAddr,
    pub interface: Option<String>,
    pub group: Option<String>,
}

impl PeerNames {
    fn named(&self, n: &str) -> bool {
        self.interface.as_deref() == Some(n) || self.group.as_deref() == Some(n)
    }
}

/// What a route map does with link bandwidths depends on the neighbour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BwStyle {
    /// In an IPv6 extended community with 64 bits.
    pub extended: bool,
    /// As an integer instead of a float.
    pub integer: bool,
}

/// Input and output of a route map run besides the attributes.
#[derive(Clone, Debug, Default)]
pub struct RmCtx {
    pub family: Option<Family>,
    pub prefix: Option<Prefix>,
    pub evpn_type: u8,
    pub peer: Option<Arc<PeerNames>>,
    /// The prefix that `match ip address prefix-list` looks at when the route has none of
    /// its own: the host or prefix in an EVPN route, the destination or else the source of
    /// a Flowspec rule.
    pub inner: Option<Prefix>,
    /// A missing LOCAL_PREF is 0 and not our default: so it is for routes of neighbours
    /// and for aggregates, but not for others of ours.
    pub no_default_pref: bool,
    /// Neighbour the route was learned from, when it is sent.
    pub src_peer: Option<Arc<PeerNames>>,
    pub ebgp: bool,
    /// AS of the instance, and the one that replaces others in a path.
    pub asn: u32,
    pub local_as: u32,
    pub rtt: u32,
    /// Sum of the bandwidths of all paths in use, and their number.
    pub multipath: (u64, u16),
    pub reference_bw: u64,
    pub bw_style: BwStyle,
    pub bw_set: bool,
    pub source_vrf: Option<Arc<str>>,
    pub interface: Option<Arc<str>>,
    pub accept_gre: bool,
    /// Key of an EVPN route.
    pub evpn_key: Box<[u8]>,
    pub local_route: bool,
    pub proto: Option<&'static str>,
    pub rpki: u8,
    pub igp_metric: u32,
    pub nh_mode: NhMode,
    /// Match against these attributes instead of the ones being changed.
    pub view: Option<Attrs>,
    /// Sequence number of the last entry that matched.
    pub seq: Option<u32>,
    pub texts: RefCell<Texts>,
}

/// What regular expressions look at, kept for the next one. For the path, the communities, the
/// large and the extended ones: what it was made from, and the text.
#[derive(Clone, Debug, Default)]
pub struct Texts([Option<(Blob, String)>; 4]);

impl Texts {
    fn get(&mut self, which: usize, of: &Blob, make: impl FnOnce() -> String) -> &str {
        let t = &mut self.0[which];
        if !t.as_ref().is_some_and(|t| t.0.ptr_eq(of)) {
            *t = None;
        }
        &t.get_or_insert_with(|| (of.clone(), make())).1
    }
}

/// The next hop, and the link-local one if there are two.
fn next_hops(a: &Attrs) -> impl Iterator<Item = IpAddr> {
    let ll = a.x().nh_ll.map(|l| IpAddr::V6(l.into()));
    [Some(a.nexthop), ll].into_iter().flatten().map(crate::scope::bare)
}

impl RmCtx {
    pub fn set_key(&mut self, fam: Family, k: KeyRef<'_>) {
        self.family = Some(fam);
        self.prefix = k.prefix(fam);
        self.inner = None;
        self.evpn_type = 0;
        if let (Family::V4Flowspec | Family::V6Flowspec, KeyRef::Raw(b)) = (fam, k) {
            self.inner = crate::engine::flow::subject(b, fam == Family::V6Flowspec);
        }
        if let (Family::Evpn, KeyRef::Raw(b)) = (fam, k) {
            self.evpn_type = b.first().copied().unwrap_or(0);
            self.evpn_key = b.into();
            self.inner = nlri::evpn_prefix(b);
        }
    }
    fn source(&self) -> Option<&Arc<PeerNames>> {
        self.src_peer.as_ref().or(self.peer.as_ref())
    }
    /// Does the route have a VNI in the place of a label? VXLAN is the default.
    fn has_vni(&self, a: &Attrs) -> bool {
        let tunnel = a.ecomm.chunks_exact(8).find(|c| c[..2] == [3, 0x0c]);
        matches!(self.evpn_type, 1 | 2 | 5) && !a.ecomm.is_empty() && tunnel.is_none_or(|c| c[6..] == [0, 8])
    }
}

impl Policies {
    /// Does the result depend on the prefix (or anything but the attributes)?
    /// If not, one evaluation is valid for all prefixes sharing an attribute set.
    pub fn per_prefix(&self, map: &str) -> bool {
        self.per_prefix_depth(map, 0)
    }
    fn per_prefix_depth(&self, map: &str, depth: u32) -> bool {
        if depth > 8 {
            return true;
        }
        self.route_maps.get(map).is_some_and(|m| {
            m.values().any(|e| {
                e.matches.iter().any(|m| {
                    matches!(
                        m,
                        Match::PrefixList(..)
                            | Match::PrefixLen(..)
                            | Match::EvpnType(_)
                            | Match::Probability(_)
                            | Match::Rpki(_)
                            | Match::SourceProto(_)
                            | Match::EvpnDefault
                            | Match::EvpnRd(_)
                            | Match::EvpnVni(_)
                            | Match::Mac(_)
                            | Match::Interface(_)
                    )
                }) || e.sets.iter().any(|s| {
                    matches!(s, Set::Bandwidth(LinkBw::Cumulative | LinkBw::NumMultipaths, _) | Set::EvpnGateway(_))
                }) || e.call.as_ref().is_some_and(|c| self.per_prefix_depth(c, depth + 1))
            })
        })
    }

    /// Does a map, or one it calls, contain a condition like this?
    pub fn uses(&self, map: &str, f: &dyn Fn(&Match) -> bool) -> bool {
        self.entries(map, 0).iter().any(|e| e.matches.iter().any(f))
    }
    pub fn uses_rtt(&self, map: &str) -> bool {
        self.entries(map, 0).iter().any(|e| e.sets.iter().any(|s| matches!(s, Set::Metric(Metric::Rtt(_)) | Set::LocalPref(Metric::Rtt(_)))))
    }
    fn entries(&self, map: &str, depth: u32) -> Vec<&RmEntry> {
        let mut v: Vec<&RmEntry> = self.route_maps.get(map).into_iter().flat_map(|m| m.values()).collect();
        for c in v.clone().iter().filter_map(|e| e.call.as_ref()).filter(|_| depth < 8) {
            v.extend(self.entries(c, depth + 1));
        }
        v
    }
    pub fn prefix_list(&self, v6: bool, name: &str) -> Option<&PrefixList> {
        self.prefix_lists[v6 as usize].get(name)
    }
    pub fn prefix_permitted(&self, list: &str, p: &Prefix) -> bool {
        let l = self.prefix_list(p.addr.is_ipv6(), list);
        // An access list without rules denies, unlike a prefix list.
        l.is_some_and(|l| if list.starts_with("acl:") { l.first(p) } else { l.permits(p) })
    }

    /// `prefix-list` and `distribute-list` of a neighbour. Routes that have no prefix,
    /// such as those of EVPN and Flowspec, do not get through any list.
    pub fn key_permitted(&self, lists: [&Option<String>; 2], p: Option<Prefix>) -> bool {
        lists.into_iter().flatten().all(|l| p.is_some_and(|p| self.prefix_permitted(l, &p)))
    }

    pub fn as_path_permitted(&self, list: &str, a: &Attrs) -> bool {
        self.as_path_lists.get(list).is_some_and(|l| l.permits_text(&aspath::to_string(&a.as_path)))
    }

    /// Run a route map. Returns false when the route is denied. An undefined
    /// route map denies everything, as in FRR.
    pub fn run(&self, map: &str, a: &mut Attrs, c: &mut RmCtx) -> bool {
        self.run_depth(map, a, c, 0)
    }

    /// To be called when all is there, before maps are run: long ones are much slower without.
    pub fn prepare(&mut self) {
        let mut maps = std::mem::take(&mut self.route_maps);
        maps.values_mut().for_each(|m| m.plan = Plan::new(m, self));
        self.route_maps = maps;
    }

    fn run_depth(&self, map: &str, a: &mut Attrs, c: &mut RmCtx, depth: u32) -> bool {
        // FRR's limit.
        if depth > 10 {
            return false;
        }
        let Some(m) = self.route_maps.get(map).filter(|m| !m.is_empty()) else { return false };
        if let Some(plan) = &m.plan {
            return self.run_plan(m, plan, a, c, depth);
        }
        // What holds at the end of the map. An entry that does not match denies, also
        // after one that did and has `on-match`; one that does not apply to such routes
        // at all changes nothing.
        let mut result = true;
        let mut from = 0;
        for (seq, e) in m.iter() {
            if *seq < from {
                continue;
            }
            match self.step(*seq, e, a, c, depth) {
                Step::Skip => {}
                Step::NoMatch => result = false,
                Step::End(permit) => return permit,
                Step::On(n) => {
                    result = true;
                    from = n;
                }
            }
        }
        result
    }

    /// The same, but only entries that can match are looked at. The others do not match.
    fn run_plan(&self, m: &RouteMap, plan: &Plan, a: &mut Attrs, c: &mut RmCtx, depth: u32) -> bool {
        let mut places = vec![];
        plan.places(c.view.as_ref().unwrap_or(a), c, &mut places);
        let mut result = true;
        // The first entry of which nothing is known, and where to go on in `places`.
        let (mut next, mut i) = (0, 0);
        while let Some(at) = places.get(i).map(|p| *p as usize) {
            i += 1;
            if at < next {
                continue;
            }
            if at > next {
                result = false;
            }
            next = at + 1;
            let seq = plan.numbers.0[at];
            let e = &m.entries[&seq];
            match self.step(seq, e, a, c, depth) {
                Step::Skip => {}
                Step::NoMatch => result = false,
                Step::End(permit) => return permit,
                Step::On(n) => {
                    result = true;
                    next = next.max(plan.numbers.place(n));
                    if plan.depends_on_attributes() && (!e.sets.is_empty() || e.call.is_some()) {
                        plan.places(c.view.as_ref().unwrap_or(a), c, &mut places);
                        i = 0;
                    }
                }
            }
        }
        result && next == plan.numbers.len()
    }

    /// What one entry does with the route.
    fn step(&self, seq: u32, e: &RmEntry, a: &mut Attrs, c: &mut RmCtx, depth: u32) -> Step {
        match self.entry(e, a, c) {
            None => return Step::Skip,
            Some(false) => return Step::NoMatch,
            Some(true) => {}
        }
        if depth == 0 {
            c.seq = Some(seq);
        }
        if !e.permit {
            return Step::End(false);
        }
        for s in &e.sets {
            self.set(s, a, c);
        }
        // A missing map changes nothing.
        if e.call.as_ref().is_some_and(|n| self.route_maps.contains_key(n) && !self.run_depth(n, a, c, depth + 1)) {
            return Step::End(false);
        }
        match e.flow {
            Flow::Exit => Step::End(true),
            Flow::Next => Step::On(0),
            Flow::Goto(n) => Step::On(n),
        }
    }

    /// Do all conditions hold? `None`: none of them is about this kind of route.
    fn entry(&self, e: &RmEntry, a: &Attrs, c: &RmCtx) -> Option<bool> {
        let mut applies = e.matches.is_empty();
        for m in &e.matches {
            if let Match::EvpnVni(_) = m {
                if !c.has_vni(c.view.as_ref().unwrap_or(a)) {
                    continue;
                }
            }
            if !self.matches(m, a, c) {
                return Some(false);
            }
            applies = true;
        }
        applies.then_some(true)
    }

    fn mac_permitted(&self, list: &str, mac: &[u8]) -> bool {
        self.mac_lists.get(list).is_some_and(|l| {
            l.values().find(|(_, (a, m))| mac.iter().zip(a).zip(m).all(|((x, a), m)| x & m == *a & m)).is_some_and(|r| r.0)
        })
    }

    fn matches(&self, m: &Match, a: &Attrs, c: &RmCtx) -> bool {
        let a = c.view.as_ref().unwrap_or(a);
        let route_v6 = c.prefix.map(|p| p.addr.is_ipv6());
        match m {
            Match::PrefixList(v6, n) => {
                let inner = c.inner.filter(|_| !n.starts_with("acl:"));
                c.prefix.or(inner).is_some_and(|p| p.addr.is_ipv6() == *v6 && self.prefix_permitted(n, &p))
            }
            Match::PrefixLen(v6, l) => c.prefix.is_some_and(|p| p.addr.is_ipv6() == *v6 && p.len == *l),
            Match::NextHopList(v6, n) => route_v6 == Some(*v6) && next_hops(a).any(|h| h.is_ipv6() == *v6 && self.prefix_permitted(n, &Prefix::host(h))),
            Match::NextHop(x) => next_hops(a).any(|h| h == *x),
            Match::NextHopLen(v6, n) => *n == 32 && next_hops(a).any(|h| h.is_ipv6() == *v6),
            Match::AsPath(n) => {
                let mut t = c.texts.borrow_mut();
                self.as_path_lists.get(n).is_some_and(|l| l.permits_text(t.get(0, &a.as_path, || aspath::to_string(&a.as_path))))
            }
            Match::Community(n, exact, any) => {
                let text = |l: &RegexList| l.permits_text(c.texts.borrow_mut().get(1, &a.comm, || attr::comm_string(a)));
                self.comm_lists.get(n).is_some_and(|l| l.permits(&a.comm, text, *exact, *any))
            }
            Match::LargeCommunity(n, exact, any) => {
                let text = |l: &RegexList| l.permits_text(c.texts.borrow_mut().get(2, &a.lcomm, || attr::lcomm_string(a)));
                self.lcomm_lists.get(n).is_some_and(|l| l.permits(&a.lcomm, text, *exact, *any))
            }
            Match::ExtCommunity(n, exact, any) => {
                let text = |l: &RegexList| l.permits_text(c.texts.borrow_mut().get(3, &a.ecomm, || attr::ecomm_string(a)));
                self.ecomm_lists.get(n).is_some_and(|l| l.permits(&a.ecomm, text, *exact, *any))
            }
            // Without the attribute it is 0.
            Match::Metric(v) => *v == if a.has(attr::F_MED) { a.med } else { 0 },
            Match::LocalPref(v) => *v == if c.no_default_pref && !a.has(attr::F_LOCAL_PREF) { 0 } else { a.local_pref },
            Match::Origin(v) => a.origin == *v,
            Match::Peer(p) => c.peer.as_ref().is_some_and(|x| x.addr == *p),
            Match::PeerLocal => c.local_route,
            Match::Tag(t) => a.x().tag == *t,
            Match::Rpki(s) => c.rpki == *s,
            Match::SourceProto(p) => c.proto.unwrap_or("bgp") == p,
            Match::EvpnType(t) => c.evpn_type == *t,
            Match::AsPathCount(n) => aspath::length(&a.as_path) <= *n,
            Match::CommunityLimit(n) => a.comm.len() / 4 <= *n,
            Match::ExtCommunityLimit(n) => a.ecomm.len() / 8 <= *n,
            Match::RpkiCommunity(s) => {
                let v = a.ecomm.chunks_exact(8).find(|c| c[0] == 0x43 && c[1] == 0).map(|c| c[7]);
                // The wire values differ from ours.
                v.and_then(|v| [1, 2, 3].get(v as usize)) == Some(s)
            }
            Match::Dataplane(d) => match c.family {
                Some(Family::Evpn) => *d == attr::tunnel_type(a),
                Some(f) if f.vpn() => match d {
                    Dataplane::Mpls => a.label >> 4 > 3 && attr::srv6_service(a).is_none(),
                    Dataplane::Srv6 => attr::srv6_service(a).is_some(),
                    Dataplane::Vxlan => false,
                },
                _ => true,
            },
            Match::Alias(n) => self.aliases.get(n).is_some_and(|v| {
                let have = |t: String| t.split(' ').any(|x| v.iter().any(|y| y == x));
                have(attr::comm_string(a)) || have(attr::lcomm_string(a))
            }),
            Match::EvpnDefault => c.evpn_type == 5 && c.evpn_key.get(13) == Some(&0),
            Match::EvpnRd(rd) => c.evpn_key.get(1..9) == Some(&rd.0[..]),
            Match::EvpnVni(v) => match c.evpn_type {
                1 | 2 | 5 => attr::evpn_vni(&a.x().nlri) == Some(*v),
                _ => false,
            },
            Match::RouteSource(v6, n) => c
                .peer
                .as_ref()
                .filter(|_| route_v6 == Some(*v6))
                .is_some_and(|p| p.addr.is_ipv6() == *v6 && self.prefix_permitted(n, &Prefix::host(p.addr))),
            Match::Mac(n) => c.evpn_type == 2 && c.evpn_key.get(14..20).is_some_and(|m| self.mac_permitted(n, m)),
            Match::PeerName(n) => c.peer.as_ref().is_some_and(|p| p.named(n)),
            Match::SrcPeer(p) => c.source().is_some_and(|x| x.addr == *p),
            Match::SrcPeerName(n) => c.source().is_some_and(|x| x.named(n)),
            Match::SourceVrf(n) => c.source_vrf.as_deref() == Some(n),
            Match::Blackhole(v6) => {
                c.prefix.is_some_and(|p| p.addr.is_ipv6() == *v6) && a.nexthop.is_unspecified() && c.interface.is_none()
            }
            Match::Interface(n) => c.interface.as_deref() == Some(n),
            Match::Probability(p) => {
                use std::hash::{BuildHasher, Hasher};
                let r = std::collections::hash_map::RandomState::new().build_hasher().finish();
                (r % 100) < *p as u64
            }
        }
    }

    fn set(&self, s: &Set, a: &mut Attrs, c: &mut RmCtx) {
        match s {
            Set::Prepend(v) => {
                for x in v.iter().rev() {
                    a.as_path = Blob::new(&aspath::prepend(&a.as_path, *x, 1, aspath::SEQ));
                }
            }
            Set::PrependLast(n) => {
                if let Some(l) = aspath::first_as(&a.as_path) {
                    a.as_path = Blob::new(&aspath::prepend(&a.as_path, l, *n, aspath::SEQ));
                }
            }
            Set::Exclude(_) if !c.ebgp => {}
            Set::Exclude(w) => a.as_path = Blob::new(&aspath::map(&a.as_path, |x| (!w.hit(self, x)).then_some(x))),
            Set::Replace(..) if !c.ebgp => {}
            Set::Replace(w, by) => {
                let by = by.unwrap_or(c.local_as);
                a.as_path = Blob::new(&aspath::map(&a.as_path, |x| Some(if w.hit(self, x) { by } else { x })))
            }
            Set::Community(v, additive) => {
                let mut n: Vec<u32> = v.clone();
                if *additive {
                    n.extend(a.communities());
                }
                a.set_communities(n);
            }
            Set::CommunityNone => a.comm = Blob::EMPTY,
            Set::CommListDelete(l) => {
                if let Some(l) = self.comm_lists.get(l) {
                    let keep: Vec<u32> = a
                        .communities()
                        .filter(|x| !l.permits_one(&x.to_be_bytes(), attr::community_str(*x)))
                        .collect();
                    a.set_communities(keep);
                }
            }
            Set::LargeCommunity(v, additive) => {
                let mut b = v.concat();
                if *additive {
                    b.extend_from_slice(&a.lcomm);
                }
                a.lcomm = attr::canon_list(&b, 12);
            }
            Set::LargeCommunityNone => a.lcomm = Blob::EMPTY,
            Set::LargeCommListDelete(l) => {
                if let Some(l) = self.lcomm_lists.get(l) {
                    let keep: Vec<u8> = a
                        .lcomm
                        .chunks_exact(12)
                        .filter(|x| {
                            let one = Attrs { lcomm: Blob::new(x), ..Default::default() };
                            !l.permits_one(x, attr::lcomm_string(&one))
                        })
                        .flatten()
                        .copied()
                        .collect();
                    a.lcomm = Blob::new(&keep);
                }
            }
            Set::ExtCommunity(sub, v) => {
                let mut b: Vec<u8> = a.ecomm.chunks_exact(8).filter(|x| *sub != 4 || x[1] != 4).flatten().copied().collect();
                b.extend(v.concat());
                a.ecomm = attr::canon_list(&b, 8);
            }
            Set::ExtCommunityNone => a.ecomm = Blob::EMPTY,
            Set::ExtCommListDelete(l) => {
                if let Some(l) = self.ecomm_lists.get(l) {
                    let keep = |x: &&[u8]| {
                        let one = Attrs { ecomm: Blob::new(x), ..Default::default() };
                        !l.permits_one(x, attr::ecomm_string(&one))
                    };
                    a.ecomm = Blob::new(&a.ecomm.chunks_exact(8).filter(keep).collect::<Vec<_>>().concat());
                }
            }
            Set::Bandwidth(b, local) => {
                let bytes = match b {
                    LinkBw::Value(v) => v * 125_000,
                    LinkBw::Cumulative => c.multipath.0,
                    LinkBw::NumMultipaths => c.reference_bw * 125_000 * c.multipath.1 as u64,
                };
                if bytes > 0 || matches!(b, LinkBw::Value(_)) {
                    attr::set_bandwidth(a, c.asn, bytes, *local, c.bw_style);
                    c.bw_set = true;
                }
            }
            Set::LocalPref(v) => {
                a.local_pref = v.apply(a.local_pref, a, c);
                a.flags |= attr::F_LOCAL_PREF;
            }
            Set::Metric(v) => {
                let med = if a.has(attr::F_MED) { a.med } else { 0 };
                a.med = v.apply(med, a, c);
                a.flags |= attr::F_MED;
            }
            Set::Origin(o) => a.origin = *o,
            Set::Weight(w) => {
                a.weight = *w;
                a.flags |= attr::F_WEIGHT;
            }
            Set::Tag(t) => a.edit_extra(|x| x.tag = *t),
            Set::NextHop(n) => {
                // `set ip next-hop` acts on IPv4 routes, `set ipv6 next-hop` on IPv6 routes.
                let v6 = c.prefix.map(|p| p.addr.is_ipv6()).or(c.family.map(|f| f.afi_safi().0 == 2));
                if v6.is_none_or(|v| v == n.is_ipv6()) {
                    a.nexthop = *n;
                    a.edit_extra(|x| x.nh_ll = None);
                    c.nh_mode = NhMode::Explicit;
                }
            }
            Set::NextHopLl(l) => a.edit_extra(|x| x.nh_ll = Some(*l)),
            Set::NextHopPeer => c.nh_mode = NhMode::PeerAddress,
            Set::NextHopUnchanged => c.nh_mode = NhMode::Unchanged,
            Set::Originator(o) => a.edit_extra(|x| x.originator = Some(*o)),
            Set::Atomic => a.flags |= attr::F_ATOMIC,
            Set::Aggregator(asn, id) => a.edit_extra(|x| x.aggregator = Some((*asn, *id))),
            Set::Aigp(v) => a.edit_extra(|x| x.aigp = Some(*v)),
            Set::AigpIgp => {
                let m = c.igp_metric as u64;
                a.edit_extra(|x| x.aigp = Some(m));
            }
            Set::Distance(d) => a.edit_extra(|x| x.distance = *d),
            Set::PreferGlobal => {
                if a.x().nh_ll.is_some() {
                    a.edit_extra(|x| x.nh_ll = None);
                }
            }
            Set::LabelIndex(0) => {}
            Set::LabelIndex(i) => attr::set_label_index(a, *i),
            Set::Table(t) => a.edit_extra(|x| x.table = *t),
            Set::Color(t) => a.edit_extra(|x| x.color = *t),
            Set::VpnNextHop(n) => {
                if c.family.is_some_and(|f| f.vpn() && (f.afi_safi().0 == 2) == n.is_ipv6()) {
                    a.nexthop = *n;
                    c.nh_mode = NhMode::Explicit;
                }
            }
            Set::EvpnGateway(g) => attr::set_evpn_gateway(a, *g),
            Set::AcceptGre => c.accept_gre = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Long lists give the same answers as going through all their rules.
    #[test]
    fn long_prefix_lists() {
        let mut x = 1u32;
        let mut below = |n: u32| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 8) % n
        };
        let mut permitted = 0;
        for round in 0..200 {
            let mut l = PrefixList::default();
            // Few addresses, so that rules overlap and there are several for a prefix.
            let prefix = |v6: bool, below: &mut dyn FnMut(u32) -> u32| {
                let a = below(4) << 30 | below(4) << 20 | below(4) << 8;
                let addr = if v6 { IpAddr::from((a as u128).to_be_bytes().map(|b| b.rotate_left(1))) } else { IpAddr::from(a.to_be_bytes()) };
                Prefix::new(addr, below(if v6 { 129 } else { 33 }) as u8).unwrap()
            };
            for seq in 0..10 + round {
                let p = prefix(seq % 3 == 0, &mut below);
                let ge = p.len + below(5) as u8;
                let rule = PrefixRule { permit: below(3) > 0, prefix: p, ge, le: ge + below(9) as u8, any: below(80) == 0, wild: None };
                l.rules_mut().insert(seq * 5, rule);
                if seq % 40 == 20 {
                    // Changes after it was used.
                    l.permits(&p);
                    l.rules_mut().remove(&(seq * 5 - 50));
                }
            }
            if round % 4 == 0 {
                let w = Wild::parse(false, &["64.0.0.0", "0.255.255.255"]).unwrap().0;
                l.rules_mut().insert(23, PrefixRule { permit: true, prefix: "0.0.0.0/0".parse().unwrap(), ge: 0, le: 128, any: false, wild: Some(Box::new((w, None))) });
            }
            for i in 0..500 {
                let p = prefix(i % 3 == 0, &mut below);
                let expected = l.rules().values().find(|r| r.matches(&p)).is_some_and(|r| r.permit);
                assert_eq!(l.permits(&p), expected, "{p:?} in {l:?}");
                permitted += expected as usize;
            }
        }
        assert!((10_000..90_000).contains(&permitted), "{permitted}");
    }

    fn dice() -> impl FnMut(u32) -> u32 {
        let mut x = 7u32;
        move |n| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 8) % n
        }
    }

    fn compiled(text: &str) -> Policies {
        let (c, w) = crate::config::Tree::parse(text).unwrap().compile().unwrap();
        assert!(w.is_empty(), "{w:?}");
        Policies::clone(&c.policies)
    }

    /// Long lists of communities and expressions give the same answers as going through
    /// all their rules.
    #[test]
    fn long_lists() {
        let mut below = dice();
        let mut permitted = 0;
        for round in 0..60 {
            let mut text = String::new();
            for i in 0..5 + round * 2 {
                let act = ["permit", "deny"][below(3) as usize / 2];
                let mut some = |of: &dyn Fn(u32) -> String| (0..1 + below(3)).map(|_| of(below(40))).collect::<Vec<_>>().join(" ");
                let c = some(&|n| format!("1:{n}"));
                let l = some(&|n| format!("1:2:{n}"));
                let seq = i * 7 % 200 + 1;
                text += &format!("bgp community-list standard C seq {seq} {act} {}\n", if below(150) == 0 { "0:0" } else { &c });
                text += &format!("bgp large-community-list standard L seq {seq} {act} {l}\n");
                text += &format!("bgp community-list expanded E seq {seq} {act} _1:{}[0-9]_\n", below(60));
                text += &format!("bgp as-path access-list A seq {seq} {act} {}\n", [format!("_{}_", below(90)), format!("^{}_", below(90)), format!("^[0-9]+_({}|{})$", below(90), below(90))][below(3) as usize]);
            }
            let p = compiled(&text);
            for _ in 0..200 {
                let mut a = Attrs { as_path: aspath::from_seq(&(0..below(6)).map(|_| 1 + below(90)).collect::<Vec<_>>()), ..Default::default() };
                a.set_communities((0..below(6)).map(|_| 1 << 16 | below(40)).collect());
                a.lcomm = attr::canon_list(&(0..below(6)).flat_map(|_| [1, 2, below(40)].map(u32::to_be_bytes).concat()).collect::<Vec<u8>>(), 12);
                for (l, b) in [(&p.comm_lists["C"], &a.comm), (&p.lcomm_lists["L"], &a.lcomm)] {
                    let CommList::Standard(rules) = l else { panic!() };
                    for (exact, any) in [(false, false), (true, false), (false, true)] {
                        let hit = |v: &Vec<u8>| CommList::contains(b, v) || v[..] == [0; 4];
                        let fits = |v: &Vec<Vec<u8>>| if any { v.iter().any(hit) } else { v.iter().all(hit) && (!exact || v.concat().len() == b.len()) };
                        let expected = rules.rules().values().find(|r| fits(&r.1)).is_some_and(|r| r.0);
                        assert_eq!(l.permits(b, |_| panic!(), exact, any), expected, "{b:?} {exact} {any} in {l:?}");
                        permitted += expected as usize;
                    }
                }
                let CommList::Standard(rules) = &p.comm_lists["C"] else { panic!() };
                for c in a.comm.chunks_exact(4) {
                    let expected = rules.rules().values().find(|r| r.1.iter().any(|x| x == c)).is_some_and(|r| r.0);
                    assert_eq!(rules.permits_one(c), expected);
                }
                let CommList::Expanded(e) = &p.comm_lists["E"] else { panic!() };
                for (l, t) in [(e, attr::comm_string(&a)), (&p.as_path_lists["A"], aspath::to_string(&a.as_path))] {
                    let expected = l.rules().values().find(|r| r.1.is_match(&t)).is_some_and(|r| r.0);
                    assert_eq!(l.permits_text(&t), expected, "{t} in {l:?}");
                    permitted += expected as usize;
                }
            }
        }
        assert!((5_000..60_000).contains(&permitted), "{permitted}");
    }

    /// Looking only at the entries that can match makes no difference.
    #[test]
    fn long_route_maps() {
        let mut below = dice();
        let (mut permitted, mut planned, mut matched) = (0, 0, HashSet::new());
        for round in 0..100 {
            let mut text = String::new();
            for i in 0..12 {
                for r in 0..below(4) {
                    let act = ["permit", "deny"][below(4) as usize / 3];
                    let le = ["", " le 24", " le 32"][below(3) as usize];
                    text += &format!("ip prefix-list P{i} seq {} {act} 10.{}.0.0/16{le}\n", r + 1, below(6));
                    text += &format!("ipv6 prefix-list P{i} seq {} {act} 2001:db8:{}::/48 le 64\n", r + 1, below(6));
                    text += &format!("access-list P{i} seq {} {act} 10.{}.0.0/16\n", r + 1, below(6));
                    text += &format!("bgp community-list standard C{i} seq {} {act} 1:{} 1:{}\n", r + 1, below(6), below(6));
                    text += &format!("bgp large-community-list standard C{i} seq {} {act} 1:1:{}\n", r + 1, below(6));
                    text += &format!("bgp extcommunity-list standard C{i} seq {} {act} rt 1:{}\n", r + 1, below(6));
                    text += &format!("bgp as-path access-list A{i} seq {} {act} _{}_\n", r + 1, below(6));
                }
            }
            text += "ip prefix-list ANY permit any\n";
            for map in ["M", "N"] {
                for i in 0..4 + below(20) {
                    text += &format!("route-map {map} {} {}\n", ["permit", "deny"][below(5) as usize / 4], 10 * i + 10);
                    for _ in 0..below(3) {
                        let n = below(14);
                        text += &match below(12) {
                            0..4 => format!(" match ip address prefix-list P{n}\n"),
                            4 => format!(" match ipv6 address prefix-list P{n}\n"),
                            5 => format!(" match ip address P{n}\n"),
                            6 => format!(" match community C{n}{}\n", ["", " exact-match", " any"][below(3) as usize]),
                            7 => format!(" match large-community C{n}\n"),
                            8 => format!(" match extcommunity C{n}\n"),
                            9 => format!(" match as-path A{n}\n"),
                            10 => " match ip address prefix-list ANY\n".into(),
                            _ => format!(" match metric {}\n", below(2)),
                        };
                    }
                    let n = below(6);
                    text += &match below(7) {
                        0 => format!(" set community 1:{n} additive\n"),
                        1 => format!(" set community 1:{n}\n"),
                        2 => format!(" set large-community 1:1:{n} additive\n"),
                        3 => format!(" set comm-list C{n} delete\n"),
                        4 => format!(" set extcommunity rt 1:{n}\n"),
                        _ => format!(" set local-preference {i}\n"),
                    };
                    match below(5) {
                        0 | 1 => text += " on-match next\n",
                        2 => text += &format!(" on-match goto {}\n", 10 * i + 15 + below(50)),
                        _ => {}
                    }
                    if map == "M" && below(8) == 0 {
                        text += " call N\n";
                    }
                }
            }
            let p = compiled(&text);
            planned += p.route_maps.values().filter(|m| m.plan.is_some()).count();
            let mut all = p.clone();
            all.route_maps.values_mut().for_each(|m| m.plan = None);
            for i in 0..100 {
                let mut a = Attrs { as_path: aspath::from_seq(&[below(6) + 1, below(6) + 1]), ..Default::default() };
                a.set_communities((0..below(4)).map(|_| 1 << 16 | below(6)).collect());
                a.lcomm = attr::canon_list(&(0..below(3)).flat_map(|_| [1, 1, below(6)].map(u32::to_be_bytes).concat()).collect::<Vec<u8>>(), 12);
                a.ecomm = attr::canon_list(&(0..below(3)).flat_map(|_| [0, 2, 0, 1, 0, 0, 0, below(6) as u8]).collect::<Vec<u8>>(), 8);
                let prefix = match below(5) {
                    0 => format!("2001:db8:{}::/{}", below(6), 48 + below(20)),
                    _ => format!("10.{}.0.0/{}", below(6), 14 + below(12)),
                };
                let view = (i % 10 == 0).then(|| a.clone());
                let prefix: Option<Prefix> = (i % 15 != 1).then(|| prefix.parse().unwrap());
                let go = |p: &Policies| {
                    let (mut a, mut c) = (a.clone(), RmCtx { prefix, view: view.clone(), ebgp: true, ..Default::default() });
                    let r = p.run("M", &mut a, &mut c);
                    (r, a, c.seq)
                };
                let (one, other) = (go(&p), go(&all));
                assert!(one == other, "round {round}: {prefix:?} {a:?}\n{one:?}\n{other:?}\n{text}");
                permitted += one.0 as usize;
                matched.insert(one.2);
            }
        }
        assert!((1_000..9_000).contains(&permitted) && planned > 130 && matched.len() > 15, "{permitted} {planned} {matched:?}");
    }
}
