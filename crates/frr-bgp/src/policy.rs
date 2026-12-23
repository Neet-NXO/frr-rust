//! Prefix lists, AS-path lists, community lists and route maps.

use crate::blob::Blob;
use crate::wire::attr::{self, Attrs};
use crate::wire::aspath;
use crate::wire::nlri::{Family, KeyRef, Prefix};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

#[derive(Clone, Debug)]
pub struct PrefixRule {
    pub permit: bool,
    pub prefix: Prefix,
    pub ge: u8,
    pub le: u8,
    /// `any`: matches every prefix of either family.
    pub any: bool,
}

/// Rules by sequence number; the implicit end is deny.
#[derive(Clone, Debug, Default)]
pub struct PrefixList(pub BTreeMap<u32, PrefixRule>);

impl PrefixList {
    pub fn permits(&self, p: &Prefix) -> bool {
        self.0
            .values()
            .find(|r| r.any || (p.len >= r.ge && p.len <= r.le && r.prefix.contains(p)))
            .is_some_and(|r| r.permit)
    }
}

#[derive(Clone, Debug, Default)]
pub struct RegexList(pub Vec<(bool, Regex)>);

impl RegexList {
    pub fn permits(&self, s: &str) -> bool {
        self.0.iter().find(|(_, r)| r.is_match(s)).is_some_and(|r| r.0)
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
    Standard(Vec<(bool, Vec<Vec<u8>>)>),
    Expanded(RegexList),
}

impl CommList {
    fn contains(b: &[u8], v: &[u8]) -> bool {
        b.chunks_exact(v.len()).any(|c| c == v)
    }
    pub fn permits(&self, b: &[u8], text: impl Fn() -> String, exact: bool, any: bool) -> bool {
        match self {
            CommList::Standard(rules) => rules
                .iter()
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
                rules.iter().find(|(_, v)| v.iter().any(|x| x[..] == *one)).is_some_and(|r| r.0)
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
    NextHopList(bool, String),
    NextHop(IpAddr),
    AsPath(String),
    Community(String, bool, bool),
    LargeCommunity(String, bool, bool),
    ExtCommunity(String),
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
    Exclude(Vec<u32>),
    /// Replace all (`None`) or one ASN with the local AS.
    Replace(Option<u32>),
    Community(Vec<u32>, bool),
    CommunityNone,
    CommListDelete(String),
    LargeCommunity(Vec<[u8; 12]>, bool),
    LargeCommunityNone,
    LargeCommListDelete(String),
    /// Subtype and values; replaces the existing ones of that subtype.
    ExtCommunity(u8, Vec<[u8; 8]>),
    LocalPref(Arith),
    Metric(Arith),
    MetricIgp,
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
    Distance(u8),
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

/// Input and output of a route map run besides the attributes.
#[derive(Clone, Debug, Default)]
pub struct RmCtx {
    pub family: Option<Family>,
    pub prefix: Option<Prefix>,
    pub evpn_type: u8,
    pub peer: Option<IpAddr>,
    pub local_as: u32,
    pub local_route: bool,
    pub proto: Option<&'static str>,
    pub rpki: u8,
    pub igp_metric: u32,
    pub nh_mode: NhMode,
    pub distance: Option<u8>,
}

impl RmCtx {
    pub fn set_key(&mut self, fam: Family, k: KeyRef<'_>) {
        self.family = Some(fam);
        self.prefix = k.prefix(fam);
        self.evpn_type = match (fam, k) {
            (Family::Evpn, KeyRef::Raw(b)) => b.first().copied().unwrap_or(0),
            _ => 0,
        };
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
                    )
                }) || e.call.as_ref().is_some_and(|c| self.per_prefix_depth(c, depth + 1))
            })
        })
    }

    pub fn prefix_permitted(&self, list: &str, p: &Prefix) -> bool {
        self.prefix_lists.get(&(p.addr.is_ipv6(), list.to_string())).is_some_and(|l| l.permits(p))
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
        let Some(m) = self.route_maps.get(map) else { return false };
        if depth > 16 {
            return false;
        }
        let mut from = 0;
        let mut permitted = false;
        for (seq, e) in m {
            if *seq < from {
                continue;
            }
            if !e.matches.iter().all(|x| self.matches(x, a, c)) {
                continue;
            }
            if !e.permit {
                return false;
            }
            for s in &e.sets {
                self.set(s, a, c);
            }
            if let Some(call) = &e.call {
                if !self.run_depth(call, a, c, depth + 1) {
                    return false;
                }
            }
            permitted = true;
            match e.flow {
                Flow::Exit => return true,
                Flow::Next => {}
                Flow::Goto(n) => from = n,
            }
        }
        permitted
    }

    fn matches(&self, m: &Match, a: &Attrs, c: &RmCtx) -> bool {
        match m {
            Match::PrefixList(v6, n) => c.prefix.is_some_and(|p| p.addr.is_ipv6() == *v6 && self.prefix_permitted(n, &p)),
            Match::PrefixLen(v6, l) => c.prefix.is_some_and(|p| p.addr.is_ipv6() == *v6 && p.len == *l),
            Match::NextHopList(v6, n) => {
                a.nexthop.is_ipv6() == *v6 && self.prefix_permitted(n, &Prefix::host(a.nexthop))
            }
            Match::NextHop(x) => a.nexthop == *x,
            Match::AsPath(n) => self.as_path_permitted(n, a),
            Match::Community(n, exact, any) => {
                self.comm_lists.get(n).is_some_and(|l| l.permits(&a.comm, || attr::comm_string(a), *exact, *any))
            }
            Match::LargeCommunity(n, exact, any) => {
                self.lcomm_lists.get(n).is_some_and(|l| l.permits(&a.lcomm, || attr::lcomm_string(a), *exact, *any))
            }
            Match::ExtCommunity(n) => {
                self.ecomm_lists.get(n).is_some_and(|l| l.permits(&a.ecomm, || attr::ecomm_string(a), false, false))
            }
            Match::Metric(v) => a.has(attr::F_MED) && a.med == *v,
            Match::LocalPref(v) => a.local_pref == *v,
            Match::Origin(v) => a.origin == *v,
            Match::Peer(p) => c.peer == Some(*p),
            Match::PeerLocal => c.local_route,
            Match::Tag(t) => a.x().tag == *t,
            Match::Rpki(s) => c.rpki == *s,
            Match::SourceProto(p) => c.proto.unwrap_or("bgp") == p,
            Match::EvpnType(t) => c.evpn_type == *t,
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
            Set::Exclude(v) => a.as_path = Blob::new(&aspath::map(&a.as_path, |x| (!v.contains(&x)).then_some(x))),
            Set::Replace(w) => {
                let me = c.local_as;
                a.as_path = Blob::new(&aspath::map(&a.as_path, |x| Some(if w.is_none_or(|w| w == x) { me } else { x })))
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
                let mut b: Vec<u8> = a.ecomm.chunks_exact(8).filter(|x| x[1] != *sub).flatten().copied().collect();
                b.extend(v.concat());
                a.ecomm = attr::canon_list(&b, 8);
            }
            Set::LocalPref(v) => {
                a.local_pref = v.apply(a.local_pref);
                a.flags |= attr::F_LOCAL_PREF;
            }
            Set::Metric(v) => {
                a.med = v.apply(if a.has(attr::F_MED) { a.med } else { 0 });
                a.flags |= attr::F_MED;
            }
            Set::MetricIgp => {
                a.med = c.igp_metric;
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
            Set::Distance(d) => c.distance = Some(*d),
        }
    }
}
