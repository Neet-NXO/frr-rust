//! Labels of distant routers for the remote loop-free alternates of IGPs, RFC 7490.

use crate::engine::{Id, Ldp, Out, Source};
use ldp_api::{RemoteLabels, Tunnel};
use rib_api::Prefix;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct Remote {
    want: BTreeSet<Tunnel>,
    /// Prefixes whose labels matter: the wanted ones, and those of the routers.
    prefixes: BTreeSet<Prefix>,
    told: BTreeMap<Tunnel, RemoteLabels>,
    /// Something is to be told.
    pub changed: bool,
}

impl Remote {
    /// Returns whether this is new.
    pub fn want(&mut self, want: BTreeSet<Tunnel>) -> bool {
        if self.want == want {
            return false;
        }
        self.told.retain(|t, _| want.contains(t));
        self.prefixes = want
            .iter()
            .flat_map(|(pq, p)| [Prefix::host(IpAddr::V4(*pq)), *p])
            .collect();
        self.want = want;
        self.changed = true;
        true
    }

    pub fn wanted(&self) -> &BTreeSet<Tunnel> {
        &self.want
    }
    pub fn told(&self) -> &BTreeMap<Tunnel, RemoteLabels> {
        &self.told
    }

    /// The addresses of the distant routers.
    pub fn routers(&self) -> BTreeSet<IpAddr> {
        self.want.iter().map(|t| t.0.into()).collect()
    }

    /// Something about the labels for a prefix is different.
    pub fn touch(&mut self, p: &Prefix) {
        self.changed |= self.prefixes.contains(p);
    }
}

impl Ldp {
    /// The neighbor with this address, preferably the one that we have said hello to
    /// there.
    fn router_at(&self, a: IpAddr) -> Option<Id> {
        let up = |id: &Id| self.nbrs.get(id).is_some_and(|n| n.operational());
        let target = self.adjs.keys().find(|k| k.0 == Source::Target(a));
        let other = || {
            let mut n = self.nbrs.iter();
            n.find(|(_, n)| n.remote == a || n.addrs.contains(&a))
                .map(|n| *n.0)
        };
        target.map(|k| k.1).or_else(other).filter(up)
    }

    /// Report the labels that are different now.
    pub(crate) fn tell_remote(&mut self) {
        let linked: BTreeSet<Id> = self
            .adjs
            .keys()
            .filter(|k| matches!(k.0, Source::Link { .. }))
            .map(|k| k.1)
            .collect();
        let mut routers = BTreeMap::new();
        for a in self.remote.routers() {
            let Some(id) = self.router_at(a) else { continue };
            let labels = self.lib.map.get(&Prefix::host(a)).map(|b| &b.received);
            let mut hops = vec![];
            for (n, l) in labels.into_iter().flat_map(|l| l.iter()).filter(|x| linked.contains(x.0)) {
                hops.extend(self.nbrs[n].addrs.iter().map(|a| (*a, *l)));
            }
            routers.insert(a, (id, hops));
        }
        for t in &self.remote.want {
            let new = routers.get(&IpAddr::V4(t.0)).and_then(|(id, hops)| {
                let label = *self.lib.map.get(&t.1)?.received.get(id)?;
                let hops = hops.clone();
                Some(RemoteLabels { label, hops }).filter(|l| !l.hops.is_empty())
            });
            if self.remote.told.get(t) != new.as_ref() {
                self.out.push(Out::Remote(*t, new.clone()));
                match new {
                    Some(l) => drop(self.remote.told.insert(*t, l)),
                    None => drop(self.remote.told.remove(t)),
                }
            }
        }
    }
}
