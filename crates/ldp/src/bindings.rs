//! The label information base: which label we and our neighbors use for each
//! prefix, and what follows for forwarding.
//!
//! Labels are advertised unsolicited, to all neighbors, and everything the
//! neighbors say is kept (liberal retention).

use crate::config::Allocate;
use crate::engine::{Id, Ldp, Out};
use crate::packet::{status, *};
use module_api::warn;
use proto_rt::SmallMap;
use rib_api::{
    Encap, FecLabel, LabelAction, Labels, NextHop, NextHopGroup, Prefix, Proto, RouteAttrs,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::time::Instant;

const LABELS_AT_ONCE: u32 = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub proto: Proto,
    /// Gateways and interfaces. Empty if this router is the way out.
    pub hops: Vec<(IpAddr, u32)>,
}

/// Handed over as it is, like [`Ldp`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Binding {
    pub route: Option<Route>,
    /// A label of our pool. Kept as long as some neighbor may still use it.
    own: Option<u32>,
    /// What we want neighbors to use: `own` or a null label.
    pub local: Option<u32>,
    pub received: SmallMap<Id, u32>,
    pub sent: SmallMap<Id, u32>,
    /// Withdrawn, but not released yet, in this order. Each withdrawal is answered with a
    /// release: until all are there, one may not be about what was sent since.
    withdrawn: SmallMap<Id, Vec<u32>>,
    /// What the RIB has been told.
    fec: Vec<FecLabel>,
    cross: Option<(u32, NextHopGroup)>,
}

impl Binding {
    /// Is the label from this neighbor used for forwarding?
    pub fn in_use(&self, ldp: &Ldp, id: Id) -> bool {
        self.fec
            .iter()
            .any(|f| ldp.neighbor_at(f.gateway, f.ifindex) == Some(id))
    }
}

/// Free labels, in blocks from the RIB. The one that was returned last is used
/// last, in case somebody still sends packets with it.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct Pool {
    pub free: VecDeque<u32>,
    asked: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct Lib {
    /// Handed over one by one.
    #[serde(skip)]
    pub map: BTreeMap<Prefix, Binding>,
    pub pool: Pool,
    /// Prefixes waiting for a label.
    starved: BTreeSet<Prefix>,
}

/// Prefixes that never get labels.
fn unsuitable(p: &Prefix) -> bool {
    p.is_default()
        || p.addr().is_loopback()
        || p.addr().is_multicast()
        || matches!(p.addr(), IpAddr::V6(a) if proto_rt::ifaces::is_link_local(a))
}

pub(crate) fn null_label(v6: bool, explicit: bool) -> u32 {
    match (explicit, v6) {
        (false, _) => Labels::IMPLICIT_NULL,
        (true, false) => 0,
        (true, true) => 2,
    }
}

/// The labels to push to have a packet arrive with `label` at a neighbor.
fn push(label: u32) -> Encap {
    match label {
        Labels::IMPLICIT_NULL => Encap::None,
        l => Encap::Mpls(Labels::new(&[l]).expect("checked when received")),
    }
}

impl Ldp {
    /// A route was selected in the RIB, or is gone.
    pub fn route(&mut self, p: Prefix, proto: Proto, route: Option<&RouteAttrs>, now: Instant) {
        if unsuitable(&p) || matches!(proto, Proto::Bgp | Proto::Ldp | Proto::Nhrp) {
            return;
        }
        let route = route.map(|r| {
            let hops = r
                .group
                .nexthops()
                .iter()
                .filter(|h| !h.backup && h.vrf.is_none());
            let mut hops: Vec<_> = hops.filter_map(|h| Some((h.gateway?, h.ifindex))).collect();
            hops.sort_unstable();
            hops.dedup();
            Route { proto, hops }
        });
        let old = self.lib.map.get(&p).and_then(|b| b.route.as_ref());
        // The end of a route that another protocol has replaced already.
        if route.is_none() && old.is_some_and(|r| r.proto != proto) {
            return;
        }
        self.set_route(p, route, now);
    }

    fn set_route(&mut self, p: Prefix, route: Option<Route>, now: Instant) {
        match self.lib.map.get_mut(&p) {
            Some(b) if b.route == route => return,
            Some(b) => b.route = route,
            None if route.is_none() => return,
            None => drop(self.lib.map.insert(p, Binding { route, ..Default::default() })),
        }
        self.update(p, now);
    }

    /// After a hand-over: what `own` has heard from the RIB since it was started, instead of
    /// what the old process knew. The labels stay where that is the same.
    pub(crate) fn take_routes(&mut self, own: Lib, now: Instant) {
        if self.lib.pool.asked {
            // The answer was for the old one.
            self.out.push(Out::AllocateLabels(LABELS_AT_ONCE));
        }
        let mut routes: BTreeMap<Prefix, Option<Route>> = self.lib.map.keys().map(|p| (*p, None)).collect();
        routes.extend(own.map.into_iter().map(|(p, b)| (p, b.route)));
        for (p, r) in routes {
            self.set_route(p, r, now);
        }
    }

    /// The RIB gave us labels.
    pub fn labels(&mut self, start: u32, size: u32, now: Instant) {
        self.lib.pool.asked = false;
        self.lib.pool.free.extend(start..start.saturating_add(size));
        if size == 0 {
            warn!("ldp: there are no labels left");
            return;
        }
        for p in std::mem::take(&mut self.lib.starved) {
            self.update(p, now);
        }
        self.flush(now);
    }

    pub(crate) fn take_label(&mut self) -> Option<u32> {
        let l = self.lib.pool.free.pop_front();
        if self.lib.pool.free.len() < LABELS_AT_ONCE as usize / 8 && !self.lib.pool.asked {
            self.lib.pool.asked = true;
            self.out.push(Out::AllocateLabels(LABELS_AT_ONCE));
        }
        l
    }
    pub(crate) fn return_label(&mut self, l: u32) {
        self.lib.pool.free.push_back(l);
    }

    fn acl(&self, name: &str, p: &Prefix) -> bool {
        self.filters.access_list(name, p).unwrap_or(false)
    }
    fn acl_or_all(&self, name: &Option<String>, p: &Prefix) -> bool {
        name.as_ref().is_none_or(|n| self.acl(n, p))
    }

    fn may_allocate(&self, p: &Prefix) -> bool {
        match &self.conf.af[p.is_ipv6() as usize].allocate {
            None => true,
            Some(Allocate::HostRoutes) => p.len() == Prefix::host(p.addr()).len(),
            Some(Allocate::For(a)) => self.acl(a, p),
        }
    }

    fn may_accept(&self, id: Id, p: &Prefix) -> bool {
        let af = &self.conf.af[p.is_ipv6() as usize];
        self.acl_or_all(&af.accept_from, &Prefix::host(id.into()))
            && self.acl_or_all(&af.accept_for, p)
    }

    /// Bring everything about a prefix in line with the current state.
    pub(crate) fn update(&mut self, p: Prefix, now: Instant) {
        self.remote.touch(&p);
        let v6 = p.is_ipv6();
        let Some(mut b) = self.lib.map.remove(&p) else {
            return;
        };
        let active = self.id.is_some() && self.conf.af[v6 as usize].enabled;
        let egress = b.route.as_ref().is_some_and(|r| r.hops.is_empty());

        // Labels of the next hops.
        let mut fec = vec![];
        let mut cross = vec![];
        for (gateway, ifindex) in b.route.iter().flat_map(|r| r.hops.iter().copied()) {
            let label = self
                .neighbor_at(gateway, ifindex)
                .and_then(|n| b.received.get(&n).copied());
            let label = match label {
                Some(l) => Some(l),
                None if self.conf.allow_broken => Some(Labels::IMPLICIT_NULL),
                None => None,
            };
            if let Some(label) = label.filter(|_| active) {
                fec.push(FecLabel {
                    gateway,
                    ifindex,
                    label,
                });
                cross.push(
                    NextHop {
                        ifindex,
                        ..NextHop::gateway(gateway)
                    }
                    .with_encap(push(label)),
                );
            }
        }

        // Our own label.
        b.local = if !active || b.route.is_none() || !self.may_allocate(&p) {
            None
        } else if egress {
            let explicit = match &self.conf.af[v6 as usize].explicit_null {
                None => false,
                Some(a) => self.acl_or_all(a, &p),
            };
            Some(null_label(v6, explicit))
        } else {
            if b.own.is_none() {
                b.own = self.take_label();
                if b.own.is_none() {
                    self.lib.starved.insert(p);
                }
            }
            b.own
        };

        // Tell the neighbors.
        let ready = egress || !self.conf.ordered || !fec.is_empty();
        let offer = b.local.filter(|_| ready);
        let for_ok =
            offer.is_some() && self.acl_or_all(&self.conf.af[v6 as usize].advertise_for, &p);
        for id in self.operational() {
            let to = &self.conf.af[v6 as usize].advertise_to;
            let ok =
                for_ok && self.nbrs[&id].uses(v6) && self.acl_or_all(to, &Prefix::host(id.into()));
            let want = offer.filter(|_| ok);
            let have = b.sent.get(&id).copied();
            if want == have {
                continue;
            }
            if let Some(l) = have {
                b.sent.remove(&id);
                b.withdrawn.get_or_insert(id, vec![]).push(l);
                self.send(
                    id,
                    Body::Label(LabelMsg::new(LabelOp::Withdraw, Fec::Prefix(p), Some(l))),
                    now,
                );
            }
            if let Some(l) = want {
                b.sent.insert(id, l);
                self.send(
                    id,
                    Body::Label(LabelMsg::new(LabelOp::Mapping, Fec::Prefix(p), Some(l))),
                    now,
                );
            }
        }

        // Forwarding.
        if fec != b.fec {
            self.out.push(Out::Fec(p, fec.clone()));
            b.fec = fec;
        }
        let cross = match (b.own, b.local) {
            (Some(own), Some(l)) if own == l && !cross.is_empty() => {
                Some((own, NextHopGroup::new(cross, false)))
            }
            _ => None,
        };
        if cross != b.cross {
            if let Some((l, _)) = b
                .cross
                .as_ref()
                .filter(|c| cross.as_ref().is_none_or(|n| n.0 != c.0))
            {
                self.out.push(Out::Label(*l, None));
            }
            if let Some((l, g)) = &cross {
                self.out
                    .push(Out::Label(*l, Some(LabelAction::Forward(g.clone()))));
            }
            b.cross = cross;
        }
        self.put_back(p, b);
    }

    /// Give up what is not needed any more.
    fn put_back(&mut self, p: Prefix, mut b: Binding) {
        if let Some(own) = b.own.filter(|o| b.local != Some(*o)) {
            if !b
                .sent
                .values()
                .chain(b.withdrawn.values().flatten())
                .any(|l| *l == own)
            {
                self.return_label(own);
                b.own = None;
            }
        }
        if b.route.is_none() {
            self.lib.starved.remove(&p);
        }
        if b.route.is_some()
            || b.own.is_some()
            || !b.received.is_empty()
            || !b.sent.is_empty()
            || !b.withdrawn.is_empty()
        {
            self.lib.map.insert(p, b);
        }
    }

    pub(crate) fn update_all(&mut self, now: Instant) {
        for p in self.prefixes(|_| true) {
            self.update(p, now);
        }
    }

    /// The addresses of a neighbor have changed.
    pub(crate) fn update_from(&mut self, id: Id, now: Instant) {
        for p in self.prefixes(|b| b.received.contains_key(&id)) {
            self.update(p, now);
        }
    }

    fn prefixes(&self, f: impl Fn(&Binding) -> bool) -> Vec<Prefix> {
        self.lib
            .map
            .iter()
            .filter(|b| f(b.1))
            .map(|b| *b.0)
            .collect()
    }

    /// A session has come up.
    pub(crate) fn advertise_all(&mut self, id: Id, now: Instant) {
        self.update_all(now);
        if self.nbrs[&id].caps.unrecognized_notification {
            for ipv6 in [false, true] {
                if self.nbrs[&id].uses(ipv6) {
                    let n = Notification {
                        status: status::END_OF_LIB,
                        fecs: vec![Fec::AllPrefixes { ipv6 }],
                        ..Default::default()
                    };
                    self.send(id, Body::Notification(n), now);
                }
            }
        }
    }

    /// A session has ended.
    pub(crate) fn session_gone(&mut self, id: Id, now: Instant) {
        let l = self.prefixes(|b| {
            b.received.contains_key(&id) || b.sent.contains_key(&id) || b.withdrawn.contains_key(&id)
        });
        for p in l {
            let b = self.lib.map.get_mut(&p).unwrap();
            for m in [&mut b.received, &mut b.sent] {
                m.remove(&id);
            }
            b.withdrawn.remove(&id);
            self.update(p, now);
        }
    }

    /// `label remote accept` has changed.
    pub(crate) fn accept_changed(&mut self, v6: bool, now: Instant) {
        for p in self.prefixes(|b| !b.received.is_empty()) {
            if p.is_ipv6() != v6 {
                continue;
            }
            let denied: Vec<Id> = self.lib.map[&p]
                .received
                .keys()
                .filter(|id| !self.may_accept(**id, &p))
                .copied()
                .collect();
            if !denied.is_empty() {
                let b = self.lib.map.get_mut(&p).unwrap();
                b.received.retain(|id, _| !denied.contains(id));
                self.update(p, now);
            }
        }
        // Ask for what may have been turned down before.
        for id in self.operational() {
            if !self.nbrs[&id].uses(v6) {
                continue;
            }
            if self.nbrs[&id].caps.typed_wildcard {
                self.send(
                    id,
                    Body::Label(LabelMsg::new(
                        LabelOp::Request,
                        Fec::AllPrefixes { ipv6: v6 },
                        None,
                    )),
                    now,
                );
                continue;
            }
            for p in self.prefixes(|b| b.route.is_some() && !b.received.contains_key(&id)) {
                if p.is_ipv6() == v6 && self.may_accept(id, &p) {
                    self.send(
                        id,
                        Body::Label(LabelMsg::new(LabelOp::Request, Fec::Prefix(p), None)),
                        now,
                    );
                }
            }
        }
    }

    pub(crate) fn label_message(&mut self, id: Id, msg: u32, m: LabelMsg, now: Instant) {
        let all = |f: &Fec| match f {
            Fec::Wildcard => Some([true, true]),
            Fec::AllPrefixes { ipv6 } => Some([!ipv6, *ipv6]),
            _ => None,
        };
        for f in &m.fecs {
            if matches!(f, Fec::Pw(_) | Fec::AllPws(_) | Fec::Wildcard) {
                self.pw_message(id, msg, &m, f, now);
            }
            match (m.op, f) {
                (LabelOp::Mapping, Fec::Prefix(p)) => {
                    if unsuitable(p) || !self.may_accept(id, p) {
                        continue;
                    }
                    let label = m.label.expect("checked by the parser");
                    let old = self
                        .lib
                        .map
                        .entry(*p)
                        .or_default()
                        .received
                        .insert(id, label);
                    if let Some(o) = old.filter(|o| *o != label) {
                        self.send(
                            id,
                            Body::Label(LabelMsg::new(LabelOp::Release, *f, Some(o))),
                            now,
                        );
                    }
                    if old != Some(label) {
                        self.update(*p, now);
                    }
                }
                (LabelOp::Mapping, _) => {}
                (LabelOp::Withdraw, _) => {
                    let l = match (f, all(f)) {
                        (Fec::Prefix(p), _) => vec![*p],
                        (_, Some(af)) => {
                            let mut l = self.prefixes(|b| b.received.contains_key(&id));
                            l.retain(|p| af[p.is_ipv6() as usize]);
                            l
                        }
                        _ => continue,
                    };
                    // Before the consequences, so that it is not mistaken for the
                    // release of something newer.
                    self.send(
                        id,
                        Body::Label(LabelMsg::new(LabelOp::Release, *f, m.label)),
                        now,
                    );
                    for p in l {
                        let Some(b) = self.lib.map.get_mut(&p) else {
                            continue;
                        };
                        let have = b.received.get(&id);
                        if have.is_some() && (m.label.is_none() || m.label == have.copied()) {
                            b.received.remove(&id);
                            self.update(p, now);
                        }
                    }
                }
                (LabelOp::Release, _) => {
                    let l = match (f, all(f)) {
                        (Fec::Prefix(p), _) => vec![*p],
                        (_, Some(af)) => {
                            let mut l = self.prefixes(|b| {
                                b.sent.contains_key(&id) || b.withdrawn.contains_key(&id)
                            });
                            l.retain(|p| af[p.is_ipv6() as usize]);
                            l
                        }
                        _ => continue,
                    };
                    for p in l {
                        let Some(mut b) = self.lib.map.remove(&p) else {
                            continue;
                        };
                        let hit = |x: &u32| m.label.is_none_or(|l| l == *x);
                        let waiting = b.withdrawn.get_mut(&id);
                        if let Some((l, i)) = waiting.and_then(|l| l.iter().position(hit).map(|i| (l, i))) {
                            l.remove(i);
                            if l.is_empty() {
                                b.withdrawn.remove(&id);
                            }
                        } else if b.sent.get(&id).is_some_and(hit) {
                            // It does not want the label. Do not offer it again by ourselves.
                            b.sent.remove(&id);
                        }
                        self.put_back(p, b);
                    }
                }
                (LabelOp::Request, Fec::Prefix(p)) => {
                    match self
                        .lib
                        .map
                        .get(p)
                        .and_then(|b| b.sent.get(&id).copied().or(b.local))
                    {
                        Some(l) if self.may_answer(id, p) => {
                            self.lib.map.get_mut(p).unwrap().sent.insert(id, l);
                            let mut r = LabelMsg::new(LabelOp::Mapping, *f, Some(l));
                            r.request = Some(msg);
                            self.send(id, Body::Label(r), now);
                        }
                        _ => self.notify(id, status::NO_ROUTE, msg, 0x0401, now),
                    }
                }
                (LabelOp::Request, _) => {
                    let Some(af) = all(f) else { continue };
                    for p in self.prefixes(|b| b.sent.contains_key(&id)) {
                        if af[p.is_ipv6() as usize] {
                            let l = self.lib.map[&p].sent[&id];
                            self.send(
                                id,
                                Body::Label(LabelMsg::new(
                                    LabelOp::Mapping,
                                    Fec::Prefix(p),
                                    Some(l),
                                )),
                                now,
                            );
                        }
                    }
                }
                // Requests are always answered at once, so there is nothing to abort.
                (LabelOp::Abort, _) => {}
            }
        }
    }

    fn may_answer(&self, id: Id, p: &Prefix) -> bool {
        let af = &self.conf.af[p.is_ipv6() as usize];
        let b = &self.lib.map[p];
        self.nbrs[&id].uses(p.is_ipv6())
            && self.acl_or_all(&af.advertise_for, p)
            && self.acl_or_all(&af.advertise_to, &Prefix::host(id.into()))
            && (!self.conf.ordered
                || !b.fec.is_empty()
                || b.route.as_ref().is_some_and(|r| r.hops.is_empty()))
    }

    pub fn bindings(&self) -> &BTreeMap<Prefix, Binding> {
        &self.lib.map
    }

    /// Is there a label switched path to an address?
    pub(crate) fn has_path(&self, a: IpAddr) -> bool {
        for len in (0..=Prefix::host(a).len()).rev() {
            if let Some(b) = self
                .lib
                .map
                .get(&Prefix::new(a, len))
                .filter(|b| b.route.is_some())
            {
                return !b.fec.is_empty() || b.route.as_ref().is_some_and(|r| r.hops.is_empty());
            }
        }
        false
    }
}
