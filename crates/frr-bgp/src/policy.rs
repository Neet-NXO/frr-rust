//! Prefix lists, AS-path lists, community lists and route maps.

use crate::blob::Blob;
use crate::config::PeerAf;
use crate::wire::attr::{self, Attrs};
use crate::wire::aspath;
use crate::wire::nlri::{self, Family, KeyRef, Prefix, RouteDist};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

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

/// Rules by sequence number; the implicit end is deny.
#[derive(Clone, Default)]
pub struct PrefixList {
    rules: BTreeMap<u32, PrefixRule>,
    /// Made when a list that is not short is used for the first time.
    index: OnceLock<PrefixIndex>,
}

/// Where the rules of a list are that can match a prefix. Lists made from the
/// registries have thousands, too many to compare every route with each.
#[derive(Clone, Default)]
struct PrefixIndex {
    /// The numbers of the rules with this prefix, in order.
    by_prefix: HashMap<Prefix, Vec<u32>, foldhash::fast::FixedState>,
    /// The lengths of these prefixes, ascending.
    lengths: Vec<u8>,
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
        let ix = self.index.get_or_init(|| PrefixIndex::new(&self.rules));
        let matches = |seq: &u32| self.rules[seq].matches(p);
        let mut first = ix.others.iter().copied().find(matches);
        for len in ix.lengths.iter().copied().take_while(|l| *l <= p.len) {
            if let Some(seqs) = Prefix::new(p.addr, len).and_then(|p| ix.by_prefix.get(&p)) {
                let found = seqs.iter().copied().take_while(|s| first.is_none_or(|f| *s < f)).find(matches);
                first = found.or(first);
            }
        }
        first.is_some_and(|seq| self.rules[&seq].permit)
    }
}

impl PrefixIndex {
    fn new(rules: &BTreeMap<u32, PrefixRule>) -> PrefixIndex {
        let mut ix = PrefixIndex::default();
        for (seq, r) in rules {
            if r.any || r.wild.is_some() {
                ix.others.push(*seq);
            } else {
                ix.by_prefix.entry(r.prefix).or_default().push(*seq);
            }
        }
        ix.lengths = ix.by_prefix.keys().map(|p| p.len).collect::<BTreeSet<_>>().into_iter().collect();
        ix
    }
}

/// Rules by sequence number: permit or deny, and what they match.
pub type Rules<T> = BTreeMap<u32, (bool, T)>;

#[derive(Clone, Debug, Default)]
pub struct RegexList(pub Rules<Regex>);

impl RegexList {
    pub fn permits(&self, s: &str) -> bool {
        self.0.values().find(|(_, r)| r.is_match(s)).is_some_and(|r| r.0)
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
    Standard(Rules<Vec<Vec<u8>>>),
    Expanded(RegexList),
}

impl CommList {
    fn contains(b: &[u8], v: &[u8]) -> bool {
        b.chunks_exact(v.len()).any(|c| c == v)
    }
    pub fn permits(&self, b: &[u8], text: impl Fn() -> String, exact: bool, any: bool) -> bool {
        match self {
            CommList::Standard(rules) => rules
                .values()
                .find(|(_, vals)| {
                    let hit = |v: &Vec<u8>| Self::contains(b, v) || (v.len() == 4 && v[..] == [0; 4]);
                    if exact {
                        b.len() == vals.iter().map(|v| v.len()).sum::<usize>() && vals.iter().all(hit)
                    } else if any {
                        vals.iter().any(hit)
                    } else {
                        vals.iter().all(hit)
                    }
                })
                .is_some_and(|r| r.0),
            CommList::Expanded(r) => r.permits(&text()),
        }
    }
    /// Used by `set comm-list X delete`: is this single community permitted?
    fn permits_one(&self, one: &[u8], text: String) -> bool {
        match self {
            CommList::Standard(rules) => {
                rules.values().find(|(_, v)| v.iter().any(|x| x[..] == *one)).is_some_and(|r| r.0)
            }
            CommList::Expanded(r) => r.permits(&text),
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
            Which::List(l) => p.as_path_lists.get(l).is_some_and(|l| l.0.values().any(|(_, r)| r.is_match(&asn.to_string()))),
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

pub type RouteMap = BTreeMap<u32, RmEntry>;

#[derive(Clone, Debug, Default)]
pub struct Policies {
    /// (is IPv6, name). Access lists are stored as prefix lists under "acl:<name>".
    pub prefix_lists: HashMap<(bool, String), PrefixList>,
    pub as_path_lists: HashMap<String, RegexList>,
    pub comm_lists: HashMap<String, CommList>,
    pub lcomm_lists: HashMap<String, CommList>,
    pub ecomm_lists: HashMap<String, CommList>,
    pub route_maps: HashMap<String, RouteMap>,
    /// (permit, address, mask)
    pub mac_lists: HashMap<String, Rules<([u8; 6], [u8; 6])>>,
    /// Alias to the communities it stands for, as text.
    pub aliases: HashMap<String, Vec<String>>,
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
        fn diff<K: Clone + Eq + std::hash::Hash, V: std::fmt::Debug>(a: &HashMap<K, V>, b: &HashMap<K, V>) -> HashSet<K> {
            let text = |v: Option<&V>| v.map(|v| format!("{v:?}"));
            a.keys().chain(b.keys()).filter(|k| text(a.get(k)) != text(b.get(k))).cloned().collect()
        }
        let pl = diff(&old.prefix_lists, &new.prefix_lists);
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
                        Match::PrefixList(v6, n) | Match::NextHopList(v6, n) | Match::RouteSource(v6, n) => pl.contains(&(*v6, n.clone())),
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
        Changes { prefix_lists: pl.into_iter().map(|x| x.1).collect(), as_path_lists: paths, route_maps: maps }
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
    pub fn prefix_permitted(&self, list: &str, p: &Prefix) -> bool {
        let l = self.prefix_lists.get(&(p.addr.is_ipv6(), list.to_string()));
        // An access list without rules denies, unlike a prefix list.
        l.is_some_and(|l| if list.starts_with("acl:") { l.first(p) } else { l.permits(p) })
    }

    /// `prefix-list` and `distribute-list` of a neighbour. Routes that have no prefix,
    /// such as those of EVPN and Flowspec, do not get through any list.
    pub fn key_permitted(&self, lists: [&Option<String>; 2], p: Option<Prefix>) -> bool {
        lists.into_iter().flatten().all(|l| p.is_some_and(|p| self.prefix_permitted(l, &p)))
    }

    pub fn as_path_permitted(&self, list: &str, a: &Attrs) -> bool {
        self.as_path_lists.get(list).is_some_and(|l| l.permits(&aspath::to_string(&a.as_path)))
    }

    /// Run a route map. Returns false when the route is denied. An undefined
    /// route map denies everything, as in FRR.
    pub fn run(&self, map: &str, a: &mut Attrs, c: &mut RmCtx) -> bool {
        self.run_depth(map, a, c, 0)
    }

    fn run_depth(&self, map: &str, a: &mut Attrs, c: &mut RmCtx, depth: u32) -> bool {
        // FRR's limit.
        if depth > 10 {
            return false;
        }
        let Some(m) = self.route_maps.get(map).filter(|m| !m.is_empty()) else { return false };
        // What holds at the end of the map. An entry that does not match denies, also
        // after one that did and has `on-match`; one that does not apply to such routes
        // at all changes nothing.
        let mut result = true;
        let mut from = 0;
        for (seq, e) in m {
            if *seq < from {
                continue;
            }
            match self.entry(e, a, c) {
                None => continue,
                Some(false) => {
                    result = false;
                    continue;
                }
                Some(true) => {}
            }
            if depth == 0 {
                c.seq = Some(*seq);
            }
            if !e.permit {
                return false;
            }
            for s in &e.sets {
                self.set(s, a, c);
            }
            // A missing map changes nothing.
            if e.call.as_ref().is_some_and(|n| self.route_maps.contains_key(n) && !self.run_depth(n, a, c, depth + 1)) {
                return false;
            }
            result = true;
            match e.flow {
                Flow::Exit => return true,
                Flow::Next => {}
                Flow::Goto(n) => from = n,
            }
        }
        result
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
            Match::AsPath(n) => self.as_path_permitted(n, a),
            Match::Community(n, exact, any) => {
                self.comm_lists.get(n).is_some_and(|l| l.permits(&a.comm, || attr::comm_string(a), *exact, *any))
            }
            Match::LargeCommunity(n, exact, any) => {
                self.lcomm_lists.get(n).is_some_and(|l| l.permits(&a.lcomm, || attr::lcomm_string(a), *exact, *any))
            }
            Match::ExtCommunity(n, exact, any) => {
                self.ecomm_lists.get(n).is_some_and(|l| l.permits(&a.ecomm, || attr::ecomm_string(a), *exact, *any))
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
}
