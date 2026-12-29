//! What finds the rules and the entries of route maps that can match, so that a route is not
//! compared with all of them.

use super::{CommList, Match, Policies, RmCtx, RouteMap};
use crate::wire::attr::Attrs;
use crate::wire::nlri::Prefix;
pub use filter::find::{ByPrefix, Map};
use filter::find::{Multi, Numbers};
use regex::{Regex, RegexSet, RegexSetBuilder};

/// Regular expressions of a list, several at a time. More of them would not be faster: each
/// has to be tried by itself then.
#[derive(Clone, Debug)]
pub struct Expressions(Vec<Together>);

#[derive(Clone, Debug)]
struct Together {
    set: Option<RegexSet>,
    /// The number, and the expression.
    each: Vec<(u32, Regex)>,
}
const TOGETHER: usize = 32;

impl Expressions {
    pub fn new<'a>(all: impl Iterator<Item = (u32, &'a Regex)>) -> Expressions {
        let all: Vec<(u32, Regex)> = all.map(|(n, r)| (n, r.clone())).collect();
        let part = |each: &[(u32, Regex)]| Together {
            // For one or two, this would be slower. One that is too large is left out.
            set: (each.len() > 2).then(|| RegexSetBuilder::new(each.iter().map(|r| r.1.as_str())).build().ok()).flatten(),
            each: each.to_vec(),
        };
        Expressions(all.chunks(TOGETHER).map(part).collect())
    }
    /// The number of the first one that matches.
    pub fn first(&self, s: &str) -> Option<u32> {
        self.0.iter().find_map(|t| match &t.set {
            Some(set) => set.matches(s).iter().next().map(|i| t.each[i].0),
            None => t.each.iter().find(|r| r.1.is_match(s)).map(|r| r.0),
        })
    }
}

/// A community of any kind.
type Value = [u8; 12];
fn value(b: &[u8]) -> Value {
    let mut v = [0; 12];
    v[..b.len()].copy_from_slice(b);
    v
}

/// Rules by the communities in them.
#[derive(Clone, Debug)]
pub struct ByValue {
    rules: Multi<Value>,
    /// Those that can match without having any of their communities in the route.
    others: Vec<u32>,
}

/// Does it stand for all communities? So does 0:0 in a list for `community`.
pub fn is_wild(v: &[u8]) -> bool {
    v == [0; 4]
}

impl ByValue {
    pub fn new<'a>(rules: impl Iterator<Item = (u32, &'a Vec<Vec<u8>>)>) -> ByValue {
        let (mut v, mut others) = (vec![], vec![]);
        for (n, vals) in rules {
            if vals.is_empty() || vals.iter().any(|v| is_wild(v)) {
                others.push(n);
            } else {
                v.extend(vals.iter().map(|x| (value(x), n)));
            }
        }
        ByValue { rules: Multi::new(v), others }
    }
    /// The first rule that `fits`, of those that have something in common with the route.
    pub fn first(&self, b: &[u8], width: usize, fits: impl Fn(u32) -> bool) -> Option<u32> {
        let mut first = self.others.iter().copied().find(|n| fits(*n));
        for c in b.chunks_exact(width) {
            let found = self.rules.get(&value(c)).iter().copied().take_while(|n| first.is_none_or(|f| *n < f)).find(|n| fits(*n));
            first = found.or(first);
        }
        first
    }
    pub fn others(&self) -> &[u32] {
        &self.others
    }
    /// The first rule with this community in it.
    pub fn with(&self, c: &[u8]) -> Option<u32> {
        self.rules.get(&value(c)).first().copied()
    }
}

/// Fewer entries are gone through as fast.
const SHORT_MAP: usize = 4;
/// So many prefixes of lists are kept a second time to find the entries of a map; the entries
/// with the others are always looked at. The limit is a matter of memory: 10 MB.
const PREFIXES: usize = 300_000;

/// Which entries of a route map can match a route. For each entry one of its conditions is
/// used, one that names all prefixes or communities with which it can hold.
#[derive(Clone, Debug)]
pub struct Plan {
    pub numbers: Numbers,
    always: Vec<u32>,
    prefixes: ByPrefix,
    /// The kind (0 for `community`, then the large and the extended ones), and one of them.
    values: Multi<(u8, Value)>,
}

/// What a condition says about the routes for which it can hold.
enum Sign {
    Prefixes(Vec<Prefix>),
    Values(u8, Vec<Value>),
}

impl Plan {
    pub fn new(m: &RouteMap, lists: &Policies) -> Option<Plan> {
        if m.len() < SHORT_MAP {
            return None;
        }
        let (mut always, mut prefixes, mut values) = (vec![], vec![], vec![]);
        for (i, e) in m.values().enumerate() {
            let i = i as u32;
            let signs = e.matches.iter().filter_map(|c| sign(c, lists));
            // The one that is most seldom there, as far as this can be told from the list.
            let best = signs.min_by_key(|s| match s {
                Sign::Prefixes(p) => (0, p.len()),
                Sign::Values(_, v) => (1, v.len()),
            });
            match best {
                Some(Sign::Prefixes(p)) if prefixes.len() + p.len() <= PREFIXES => prefixes.extend(p.into_iter().map(|p| (p.addr, p.len, i))),
                Some(Sign::Values(kind, v)) => values.extend(v.into_iter().map(|v| ((kind, v), i))),
                _ => always.push(i),
            }
        }
        (always.len() < m.len()).then(|| Plan { numbers: Numbers(m.keys().copied().collect()), always, prefixes: ByPrefix::new(prefixes.into_iter()), values: Multi::new(values) })
    }

    /// Does what the entries set make a difference to the places?
    pub fn depends_on_attributes(&self) -> bool {
        !self.values.is_empty()
    }

    /// The places of the entries that can match, in order; there can be some twice.
    pub fn places(&self, a: &Attrs, c: &RmCtx, v: &mut Vec<u32>) {
        v.clear();
        v.extend(&self.always);
        if let Some(p) = c.prefix.or(c.inner) {
            self.prefixes.around(p.addr, p.len).for_each(|n| v.extend(n));
        }
        if self.depends_on_attributes() {
            for (kind, b, width) in [(0, &a.comm, 4), (1, &a.lcomm, 12), (2, &a.ecomm, 8)] {
                b.chunks_exact(width).for_each(|c| v.extend(self.values.get(&(kind, value(c)))));
            }
        }
        if v.len() > self.always.len() {
            v.sort_unstable();
        }
    }
}

fn sign(m: &Match, lists: &Policies) -> Option<Sign> {
    let of = |kind: u8, l: Option<&CommList>, all: bool| match l {
        None => Some(Sign::Values(kind, vec![])),
        Some(CommList::Expanded(_)) => None,
        Some(CommList::Standard(l)) => {
            let mut v = vec![];
            for (_, vals) in l.rules().values().filter(|r| r.0) {
                if vals.is_empty() || vals.iter().any(|x| is_wild(x)) {
                    return None;
                }
                // Of those that all have to be there, one is enough.
                v.extend(vals.iter().take(if all { 1 } else { usize::MAX }).map(|x| value(x)));
            }
            Some(Sign::Values(kind, v))
        }
    };
    match m {
        Match::PrefixList(v6, n) => {
            let Some(l) = lists.prefix_list(*v6, n) else { return Some(Sign::Prefixes(vec![])) };
            // One without rules can permit everything.
            let useless = l.rules().is_empty() || l.rules().values().any(|r| r.permit && (r.any || r.wild.is_some() || r.prefix.len == 0));
            (!useless).then(|| Sign::Prefixes(l.rules().values().filter(|r| r.permit).map(|r| r.prefix).collect()))
        }
        Match::Community(n, exact, any) => of(0, lists.comm_lists.get(n), *exact || !any),
        Match::LargeCommunity(n, exact, any) => of(1, lists.lcomm_lists.get(n), *exact || !any),
        Match::ExtCommunity(n, exact, any) => of(2, lists.ecomm_lists.get(n), *exact || !any),
        _ => None,
    }
}
