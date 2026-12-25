//! Policies: which candidate path is used, and what the RIB has to be told.

use crate::config::{self, Config, Constraints, PolicyKey};
use crate::packet::{Hop, Status};
use crate::ted;
use rib_api::Labels;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ted_api::Topology;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathKey {
    pub policy: PolicyKey,
    pub preference: u32,
}

/// A candidate path that a server has created.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Created {
    pub name: String,
    pub binding_sid: Option<u32>,
    pub server: String,
}

/// Where the segments of a candidate path are from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    None,
    /// The name of the segment list.
    Config(String),
    /// The name of the server.
    Server(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub name: String,
    pub dynamic: bool,
    /// By this server.
    pub created: Option<String>,
    pub constraints: Constraints,
    pub source: Source,
    /// Empty: unusable.
    pub hops: Vec<Hop>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    pub name: Option<String>,
    pub binding_sid: Option<u32>,
    pub candidates: BTreeMap<u32, Candidate>,
    /// The preference of the one in use.
    pub best: Option<u32>,
}

/// What a server is told about a candidate path.
#[derive(Clone, Debug, PartialEq)]
pub struct PathInfo {
    pub name: String,
    pub dynamic: bool,
    pub created: Option<String>,
    pub constraints: Constraints,
    pub hops: Vec<Hop>,
    pub binding_sid: Option<u32>,
    pub status: Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Policy(PolicyKey, Option<Labels>),
    /// How to forward packets with this label.
    Label(u32, Option<Labels>),
    Reserve(u32),
    Release(u32),
}

#[derive(Default)]
pub struct Policies {
    pub list: BTreeMap<PolicyKey, Policy>,
    /// What there is to look segments up in.
    pub known: Vec<Topology>,
    /// Segments from servers.
    pub(crate) given: BTreeMap<PathKey, (Vec<Hop>, String)>,
    pub(crate) created: BTreeMap<PathKey, Created>,
    pub(crate) up: BTreeSet<PolicyKey>,
    pub(crate) installed: BTreeMap<PolicyKey, Labels>,
    /// Labels that were asked for, and if they are ours, what they are for.
    pub(crate) binding: BTreeMap<u32, Option<Option<Labels>>>,
    pub out: Vec<Out>,
}

fn labels(hops: &[Hop]) -> Option<Labels> {
    let l: Option<Vec<u32>> = hops.iter().map(|h| h.label).collect();
    l.filter(|l| !l.is_empty()).and_then(|l| Labels::new(&l))
}

impl Policies {
    /// Segments for a dynamic path. None at all: there is no path.
    pub fn give(&mut self, key: PathKey, hops: Vec<Hop>, server: &str) {
        if hops.is_empty() {
            self.given.remove(&key);
        } else {
            self.given.insert(key, (hops, server.into()));
        }
    }
    pub fn create(&mut self, key: PathKey, path: Created) {
        self.created.insert(key, path);
    }
    pub fn remove(&mut self, key: &PathKey) {
        self.created.remove(key);
        self.given.remove(key);
    }
    /// Everything from servers.
    pub fn forget(&mut self) {
        self.created.clear();
        self.given.clear();
    }

    /// Whether the RIB can use the policy.
    pub fn usable(&mut self, key: PolicyKey, up: bool) {
        if up && self.installed.contains_key(&key) {
            self.up.insert(key);
        } else {
            self.up.remove(&key);
        }
    }
    pub fn is_up(&self, key: &PolicyKey) -> bool {
        self.up.contains(key)
    }

    /// Labels that were asked for, and have not been given to us.
    pub(crate) fn unanswered(&self) -> impl Iterator<Item = u32> + '_ {
        self.binding.iter().filter(|b| b.1.is_none()).map(|b| *b.0)
    }

    /// The answer to [`Out::Reserve`]. Call `refresh` afterwards.
    pub fn reserved(&mut self, label: u32, ok: bool) {
        if let Some(b) = self.binding.get_mut(&label) {
            if ok {
                *b = b.take().or(Some(None));
            }
        }
    }

    pub fn refresh(&mut self, conf: &Config) {
        let mut new: BTreeMap<PolicyKey, Policy> = BTreeMap::new();
        let mut lists: BTreeMap<&str, Vec<Hop>> = BTreeMap::new();
        for (key, p) in &conf.policies {
            let candidates = p.candidates.iter().map(|(preference, c)| {
                let candidate = Candidate { name: c.name.clone(), dynamic: false, created: None, constraints: Constraints::default(), source: Source::None, hops: vec![] };
                let candidate = match &c.path {
                    config::Path::Explicit(name) => match conf.lists.get(name) {
                        None => candidate,
                        Some(list) => {
                            let hops = lists.entry(name).or_insert_with(|| ted::resolve(list.values(), &self.known).unwrap_or_default());
                            Candidate { source: Source::Config(name.clone()), hops: hops.clone(), ..candidate }
                        }
                    },
                    config::Path::Dynamic(c) => {
                        let (hops, source) = match self.given.get(&PathKey { policy: *key, preference: *preference }) {
                            Some((h, s)) => (h.clone(), Source::Server(s.clone())),
                            None => (vec![], Source::None),
                        };
                        Candidate { dynamic: true, constraints: c.clone(), source, hops, ..candidate }
                    }
                };
                (*preference, candidate)
            });
            new.insert(*key, Policy { name: p.name.clone(), binding_sid: p.binding_sid, candidates: candidates.collect(), best: None });
        }
        self.created.retain(|k, _| !conf.policies.get(&k.policy).is_some_and(|p| p.candidates.contains_key(&k.preference)));
        for (k, c) in &self.created {
            let p = new.entry(k.policy).or_insert_with(|| Policy { name: Some(c.name.clone()), ..Policy::default() });
            p.binding_sid = p.binding_sid.or(c.binding_sid);
            let hops = self.given.get(k).map(|g| g.0.clone()).unwrap_or_default();
            let candidate = Candidate { name: c.name.clone(), dynamic: true, created: Some(c.server.clone()), constraints: Constraints::default(), source: Source::Server(c.server.clone()), hops };
            p.candidates.insert(k.preference, candidate);
        }
        self.given.retain(|k, _| new.get(&k.policy).and_then(|p| p.candidates.get(&k.preference)).is_some_and(|c| c.dynamic));

        let mut want = BTreeMap::new();
        let mut binding: BTreeMap<u32, Option<Labels>> = BTreeMap::new();
        for (k, p) in &mut new {
            let best = p.candidates.iter().rev().find_map(|(n, c)| Some((*n, labels(&c.hops)?)));
            p.best = best.map(|b| b.0);
            want.extend(best.map(|b| (*k, b.1)));
            if let Some(b) = p.binding_sid {
                // The first one that wants it gets it.
                binding.entry(b).or_insert(best.map(|b| b.1));
            }
        }
        self.list = new;

        self.up.retain(|k| want.contains_key(k));
        let gone: Vec<PolicyKey> = self.installed.keys().filter(|k| !want.contains_key(k)).copied().collect();
        self.out.extend(gone.into_iter().map(|k| Out::Policy(k, None)));
        for (k, l) in &want {
            if self.installed.get(k) != Some(l) {
                self.out.push(Out::Policy(*k, Some(*l)));
            }
        }
        self.installed = want;

        let out = &mut self.out;
        self.binding.retain(|b, state| {
            let keep = binding.contains_key(b);
            if !keep {
                if let Some(Some(_)) = state {
                    out.push(Out::Label(*b, None));
                }
                out.push(Out::Release(*b));
            }
            keep
        });
        for (b, want) in binding {
            match self.binding.get_mut(&b) {
                None => {
                    self.out.push(Out::Reserve(b));
                    self.binding.insert(b, None);
                }
                Some(Some(now)) if *now != want => {
                    self.out.push(Out::Label(b, want));
                    *now = want;
                }
                _ => {}
            }
        }
    }

    pub fn paths(&self) -> BTreeMap<PathKey, PathInfo> {
        let mut paths = BTreeMap::new();
        for (k, p) in &self.list {
            for (preference, c) in &p.candidates {
                let name = match (&c.created, &p.name) {
                    (Some(_), _) => c.name.clone(),
                    (None, Some(n)) => format!("{n}-{}", c.name),
                    (None, None) => format!("{}-{}-{}", k.color, k.endpoint, c.name),
                };
                let status = match p.best == Some(*preference) {
                    true if self.is_up(k) => Status::Active,
                    true => Status::GoingUp,
                    false => Status::Down,
                };
                let info = PathInfo {
                    name,
                    dynamic: c.dynamic,
                    created: c.created.clone(),
                    constraints: c.constraints.clone(),
                    hops: c.hops.clone(),
                    binding_sid: p.binding_sid,
                    status,
                };
                paths.insert(PathKey { policy: *k, preference: *preference }, info);
            }
        }
        paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{change, read};

    const CONF: &str = "segment-routing
traffic-eng
segment-list A
index 20 mpls label 16020
index 10 mpls label 16010
exit
segment-list B
index 1 mpls label 16030
exit
segment-list N
index 1 mpls label 16030
index 2 nai adjacency 1.1.1.1 2.2.2.2
exit
policy color 1 endpoint 1.1.1.1
name one
binding-sid 1111
candidate-path preference 100 name a explicit segment-list A
candidate-path preference 200 name b explicit segment-list B
candidate-path preference 300 name c dynamic
exit
candidate-path preference 400 name d explicit segment-list N
candidate-path preference 500 name e explicit segment-list missing
";

    fn key(color: u32) -> PolicyKey {
        PolicyKey { endpoint: "1.1.1.1".parse().unwrap(), color }
    }
    fn path(preference: u32) -> PathKey {
        PathKey { policy: key(1), preference }
    }
    fn l(v: &[u32]) -> Option<Labels> {
        Labels::new(v)
    }
    fn hops(v: &[u32]) -> Vec<Hop> {
        v.iter().map(|l| Hop::label(*l)).collect()
    }
    fn take(p: &mut Policies, c: &Config) -> Vec<Out> {
        p.refresh(c);
        std::mem::take(&mut p.out)
    }

    #[test]
    fn the_best_usable_path() {
        let mut c = read(CONF);
        let mut p = Policies::default();
        assert_eq!(take(&mut p, &c), [Out::Policy(key(1), l(&[16030])), Out::Reserve(1111)]);
        assert_eq!(p.list[&key(1)].best, Some(200));
        p.reserved(1111, true);
        assert_eq!(take(&mut p, &c), [Out::Label(1111, l(&[16030]))]);
        assert_eq!(take(&mut p, &c), []);

        // A server knows a path.
        p.give(path(300), hops(&[17]), "P");
        assert_eq!(take(&mut p, &c), [Out::Policy(key(1), l(&[17])), Out::Label(1111, l(&[17]))]);
        assert_eq!(p.list[&key(1)].candidates[&300].source, Source::Server("P".into()));
        p.forget();
        change(&mut c, "segment-routing\ntraffic-eng\nno segment-list B");
        assert_eq!(take(&mut p, &c), [Out::Policy(key(1), l(&[16010, 16020])), Out::Label(1111, l(&[16010, 16020]))]);
        change(&mut c, "segment-routing\ntraffic-eng\nno segment-list A");
        assert_eq!(take(&mut p, &c), [Out::Policy(key(1), None), Out::Label(1111, None)]);
        assert_eq!(p.list[&key(1)].best, None);
        change(&mut c, "no segment-routing");
        assert_eq!(take(&mut p, &c), [Out::Release(1111)]);
        assert!(p.list.is_empty());
    }

    #[test]
    fn too_many_labels() {
        let mut p = Policies::default();
        let c = read("segment-routing\ntraffic-eng\npolicy color 1 endpoint 1.1.1.1\ncandidate-path preference 1 name x dynamic");
        p.give(path(1), hops(&[99; Labels::MAX + 1]), "P");
        assert_eq!(take(&mut p, &c), []);
        p.give(path(1), hops(&[99; Labels::MAX]), "P");
        assert_eq!(take(&mut p, &c), [Out::Policy(key(1), l(&[99; Labels::MAX]))]);
    }

    #[test]
    fn a_label_that_is_taken() {
        let c = read(CONF);
        let mut p = Policies::default();
        take(&mut p, &c);
        p.reserved(1111, false);
        assert_eq!(take(&mut p, &c), []);
        // Another policy with the same one.
        let mut c = read(CONF);
        change(&mut c, "segment-routing\ntraffic-eng\npolicy color 2 endpoint 1.1.1.1\nbinding-sid 1111\ncandidate-path preference 100 name a explicit segment-list A");
        let mut p = Policies::default();
        assert_eq!(take(&mut p, &c).iter().filter(|o| matches!(o, Out::Reserve(_))).count(), 1);
        p.reserved(1111, true);
        assert_eq!(take(&mut p, &c), [Out::Label(1111, l(&[16030]))]);
    }

    #[test]
    fn what_servers_create() {
        let c = read(CONF);
        let mut p = Policies::default();
        take(&mut p, &c);
        let created = Created { name: "made".into(), binding_sid: Some(2222), server: "P".into() };
        let other = PathKey { policy: key(7), preference: 255 };
        p.create(other, created.clone());
        p.give(other, hops(&[18]), "P");
        assert_eq!(take(&mut p, &c), [Out::Policy(key(7), l(&[18])), Out::Reserve(2222)]);
        let info = &p.paths()[&other];
        assert_eq!((info.name.as_str(), info.dynamic, info.created.as_deref(), info.binding_sid), ("made", true, Some("P"), Some(2222)));
        // Next to configured ones, but not instead of them.
        p.create(path(255), created.clone());
        p.give(path(255), hops(&[19]), "P");
        p.create(path(200), created);
        assert_eq!(take(&mut p, &c), [Out::Policy(key(1), l(&[19]))]);
        assert_eq!(p.list[&key(1)].name.as_deref(), Some("one"));
        assert_eq!(p.list[&key(1)].candidates[&200].created, None);
        p.remove(&path(255));
        p.remove(&other);
        assert_eq!(take(&mut p, &c), [Out::Policy(key(7), None), Out::Policy(key(1), l(&[16030])), Out::Release(2222)]);
    }

    #[test]
    fn what_servers_are_told() {
        let mut c = read(CONF);
        let mut p = Policies::default();
        take(&mut p, &c);
        assert_eq!(p.paths()[&path(200)].status, Status::GoingUp);
        p.usable(key(1), true);
        p.usable(key(9), true);
        assert!(p.is_up(&key(1)) && !p.is_up(&key(9)));
        let paths = p.paths();
        assert_eq!(paths.len(), 5);
        assert_eq!((paths[&path(200)].name.as_str(), paths[&path(200)].status), ("one-b", Status::Active));
        assert_eq!(paths[&path(100)].status, Status::Down);
        assert_eq!(paths[&path(100)].hops, hops(&[16010, 16020]));
        assert!(paths[&path(300)].dynamic && paths[&path(300)].hops.is_empty());
        change(&mut c, "segment-routing\ntraffic-eng\npolicy color 1 endpoint 1.1.1.1\nno name");
        take(&mut p, &c);
        assert_eq!(p.paths()[&path(200)].name, "1-1.1.1.1-b");
        p.usable(key(1), false);
        assert_eq!(p.paths()[&path(200)].status, Status::GoingUp);
    }
}
