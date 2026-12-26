//! MSDP (RFC 3618): RPs tell each other about active sources. IPv4 only.

use super::*;
use crate::wire::msdp::{Msdp, MAX_ENTRIES};

const ADVERTISE: Ms = 60_000;
/// How long a source announced by a peer is remembered.
const SA_HOLD: Ms = 210_000;
/// Messages that wait for the route to their RP.
const MAX_WAITING: usize = 256;
/// Somebody else has the port, such as the process before this one, on its way out.
const LISTEN_AGAIN: Ms = 1000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerState {
    /// Shut down.
    #[default]
    Inactive,
    /// The higher address waits for the other one.
    Listen,
    Connecting,
    Established,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    /// Not to be given away: it has the password.
    #[serde(skip)]
    pub conf: MsdpPeer,
    pub local: Option<IpAddr>,
    pub mesh: Option<String>,
    pub state: PeerState,
    /// Of the connection.
    pub since: Ms,
    pub ka_at: Ms,
    pub hold_at: Ms,
    pub retry_at: Ms,
    #[serde(with = "module_api::handover::bytes")]
    input: Vec<u8>,
    pub last_reset: String,
    /// Sources learned from it.
    pub sources: u32,
    pub attempts: u32,
    pub flaps: u32,
    pub sa_tx: u32,
    pub sa_rx: u32,
    pub ka_tx: u32,
    pub ka_rx: u32,
    pub unknown_rx: u32,
    pub rpf_failures: u32,
    pub filtered_in: u32,
    pub filtered_out: u32,
}

/// Of a configured peer: options, our address, mesh group.
type Wanted = (MsdpPeer, IpAddr, Option<String>);

impl Peer {
    /// Is the other one, `a`, to connect to us?
    fn listens(&self, a: IpAddr) -> bool {
        self.state == PeerState::Listen || self.state == PeerState::Established && self.local > Some(a)
    }
}

/// An active source.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sa {
    pub rp: IpAddr,
    /// Who told us. `None`: only we ourselves know.
    pub peer: Option<IpAddr>,
    pub local: bool,
    pub since: Ms,
    pub expires: Ms,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MsdpState {
    pub peers: BTreeMap<IpAddr, Peer>,
    /// By group and source.
    pub sources: BTreeMap<(IpAddr, IpAddr), Sa>,
    adv_at: Ms,
    expire_at: Ms,
    #[serde(skip)]
    queued: Ms,
    /// RPs whose routes are followed, with the time of last use.
    rps: BTreeMap<IpAddr, Ms>,
    waiting: Vec<(IpAddr, IpAddr, Vec<(IpAddr, IpAddr)>)>,
    /// Groups where the need for sources of other RPs has to be looked at.
    #[serde(skip)]
    pub(super) groups: BTreeSet<IpAddr>,
}

impl Engine {
    /// The configured peers.
    pub(super) fn msdp_wanted(&self) -> BTreeMap<IpAddr, Wanted> {
        let c = &self.conf.msdp;
        let mut want: BTreeMap<IpAddr, (MsdpPeer, IpAddr, Option<String>)> = BTreeMap::new();
        for (name, m) in &c.mesh {
            for a in m.source.iter().flat_map(|s| m.members.iter().map(move |a| (*a, *s))) {
                // In two groups it is a member of the first.
                want.entry(a.0).or_insert((MsdpPeer::default(), a.1, Some(name.clone())));
            }
        }
        for (a, p) in &c.peers {
            if let Some(s) = p.source {
                want.insert(*a, (p.clone(), s, None));
            }
        }
        want
    }

    /// Peers that are to connect to us, with their passwords.
    pub fn msdp_listens(&self) -> BTreeMap<IpAddr, String> {
        self.msdp.peers.iter().filter(|(a, p)| p.listens(**a)).map(|(a, p)| (*a, p.conf.password.clone().unwrap_or_default())).collect()
    }

    /// Follow the configuration.
    pub fn msdp_changed(&mut self) {
        let c = self.conf.msdp.clone();
        let want = self.msdp_wanted();
        let old: Vec<IpAddr> = self.msdp.peers.keys().filter(|a| !want.contains_key(a)).copied().collect();
        for a in old {
            self.msdp_stop(a, "peer-down");
            self.msdp.peers.remove(&a);
            // What it has told us ages out.
            for s in self.msdp.sources.values_mut().filter(|s| s.peer == Some(a)) {
                s.expires = s.expires.min(self.now + SA_HOLD);
            }
        }
        let first = self.msdp.peers.is_empty() && !want.is_empty();
        for (a, (conf, local, mesh)) in want {
            let new = !self.msdp.peers.contains_key(&a);
            let p = self.msdp.peers.entry(a).or_default();
            let restart = new || p.local != Some(local) || p.conf.password != conf.password || (p.state == PeerState::Inactive) != c.shutdown;
            if restart && !new {
                self.msdp_stop(a, if c.shutdown { "shutdown" } else { "configuration changed" });
            }
            let p = self.msdp.peers.get_mut(&a).expect("just made");
            (p.conf, p.local, p.mesh) = (conf, Some(local), mesh);
            if restart && !c.shutdown {
                self.msdp_start(a);
            }
        }
        if self.msdp.peers.is_empty() || c.shutdown {
            for ((g, _), _) in std::mem::take(&mut self.msdp.sources) {
                self.msdp.groups.insert(g);
            }
            self.msdp.waiting.clear();
            for (rp, _) in std::mem::take(&mut self.msdp.rps) {
                self.untrack(rp);
            }
            self.msdp.adv_at = 0;
        }
        if first || !self.msdp.peers.is_empty() && !c.shutdown && self.msdp.adv_at == 0 {
            self.msdp.adv_at = self.now + ADVERTISE;
            // Which of our sources are to be announced?
            for (g, e) in self.groups.iter_mut().filter(|e| e.1.rp_is_me) {
                e.sources.iter_mut().for_each(|(s, x)| x.mark(*s, *g, &mut self.dirty));
            }
        }
        self.msdp_arm();
        self.settle();
    }

    fn msdp_state(&mut self, a: IpAddr, s: PeerState) {
        let p = self.msdp.peers.get_mut(&a).expect("exists");
        if p.state != s {
            p.state = s;
            p.since = self.now;
            if self.conf.msdp.log_neighbors {
                self.io.log(&format!("MSDP peer {a} state changed to {s:?}").to_lowercase().replacen("msdp", "MSDP", 1));
            }
        }
    }

    fn msdp_start(&mut self, a: IpAddr) {
        let p = self.msdp.peers.get_mut(&a).expect("exists");
        let local = p.local.expect("configured");
        let password = p.conf.password.clone();
        p.retry_at = 0;
        if local > a {
            if !self.io.msdp_listen(a, local, password.as_deref(), true) {
                p.retry_at = self.now + LISTEN_AGAIN;
            }
            self.msdp_state(a, PeerState::Listen);
        } else {
            p.attempts += 1;
            p.retry_at = self.now + self.conf.msdp.retry as Ms * 1000;
            self.io.msdp_connect(a, local, password.as_deref());
            self.msdp_state(a, PeerState::Connecting);
        }
    }

    fn msdp_stop(&mut self, a: IpAddr, why: &str) {
        let Some(p) = self.msdp.peers.get_mut(&a) else { return };
        if p.state == PeerState::Established {
            p.flaps += 1;
        }
        let listen = p.listens(a);
        p.last_reset = why.into();
        p.input = vec![];
        (p.ka_at, p.hold_at, p.retry_at) = (0, 0, 0);
        let local = p.local.expect("configured");
        self.io.msdp_close(a);
        if listen {
            self.io.msdp_listen(a, local, None, false);
        }
        self.msdp_state(a, PeerState::Inactive);
    }

    /// The connection has failed: start over.
    fn msdp_reset(&mut self, a: IpAddr, why: &str) {
        self.msdp_stop(a, why);
        let p = self.msdp.peers.get_mut(&a).expect("exists");
        if p.local > Some(a) {
            self.msdp_start(a);
        } else {
            p.retry_at = self.now + self.conf.msdp.retry as Ms * 1000;
            self.msdp_state(a, PeerState::Connecting);
        }
        self.msdp_arm();
    }

    /// Somebody connects to us. `false`: we do not want that.
    pub fn msdp_accept(&self, a: IpAddr, local: IpAddr) -> bool {
        self.msdp.peers.get(&a).is_some_and(|p| p.state == PeerState::Listen && p.local == Some(local))
    }

    /// A connection stands, in either direction.
    pub fn msdp_connected(&mut self, a: IpAddr) {
        let now = self.now;
        let Some(p) = self.msdp.peers.get_mut(&a) else { return };
        if !matches!(p.state, PeerState::Listen | PeerState::Connecting) {
            return;
        }
        p.retry_at = 0;
        p.hold_at = now + self.conf.msdp.hold as Ms * 1000;
        self.msdp_state(a, PeerState::Established);
        self.msdp_send(a, &Msdp::KeepAlive);
        self.msdp_advertise(&[a]);
        // It may be the best one for some RPs now.
        self.msdp_arm();
    }

    pub fn msdp_closed(&mut self, a: IpAddr, why: &str) {
        if self.msdp.peers.get(&a).is_some_and(|p| matches!(p.state, PeerState::Established | PeerState::Connecting)) {
            self.msdp_reset(a, why);
        }
    }

    pub fn msdp_data(&mut self, a: IpAddr, data: &[u8]) {
        let hold = self.conf.msdp.hold as Ms * 1000;
        let Some(p) = self.msdp.peers.get_mut(&a).filter(|p| p.state == PeerState::Established) else { return };
        let mut buf = std::mem::take(&mut p.input);
        buf.extend_from_slice(data);
        let mut at = 0;
        let r = loop {
            match Msdp::decode(&buf[at..]) {
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
                Ok(Some((m, n))) => {
                    at += n;
                    let p = self.msdp.peers.get_mut(&a).expect("exists");
                    p.hold_at = self.now + hold;
                    match m {
                        Msdp::KeepAlive => p.ka_rx += 1,
                        Msdp::Unknown(_) => p.unknown_rx += 1,
                        Msdp::SourceActive { rp, entries } => {
                            p.sa_rx += 1;
                            self.msdp_sa(a, rp, entries);
                        }
                    }
                }
            }
        };
        match r {
            Ok(()) => {
                buf.drain(..at);
                buf.shrink_to(4096);
                self.msdp.peers.get_mut(&a).expect("exists").input = buf;
            }
            Err(e) => self.msdp_reset(a, e),
        }
        self.msdp_arm();
        self.settle();
    }

    fn msdp_send(&mut self, a: IpAddr, m: &Msdp) {
        let ka = self.now + self.conf.msdp.keepalive as Ms * 1000;
        let p = self.msdp.peers.get_mut(&a).expect("exists");
        if p.state != PeerState::Established {
            return;
        }
        p.ka_at = ka;
        *if *m == Msdp::KeepAlive { &mut p.ka_tx } else { &mut p.sa_tx } += 1;
        self.io.msdp_send(a, &m.encode());
    }

    /// The peer from which announcements of an RP are accepted (RFC 3618, 10.1.3).
    /// `Err`: the route is not known yet.
    pub(super) fn msdp_rpf(&mut self, rp: IpAddr) -> Result<Option<IpAddr>, ()> {
        let up = |a: &IpAddr| self.msdp.peers.get(a).is_some_and(|p| p.state == PeerState::Established);
        if up(&rp) {
            return Ok(Some(rp));
        }
        if self.msdp.rps.insert(rp, self.now).is_none() {
            self.track(rp);
        }
        let Some(r) = self.routes.get(&rp).and_then(|t| t.route.as_ref()) else { return Err(()) };
        let up = |a: &IpAddr| self.msdp.peers.get(a).is_some_and(|p| p.state == PeerState::Established);
        let Some((from, asn)) = r.learned else {
            return Ok(r.nexthops.iter().filter_map(|n| n.gateway).chain(r.gateways.iter().copied()).find(up));
        };
        // (ii) the next hop of BGP, (iii) the neighbor that announced the route, or
        // (iv) the peer with the highest address in the closest AS. FRR takes the lowest,
        // and leaves (iii) out.
        let near = self.msdp.peers.iter().filter(|(a, p)| p.conf.asn == Some(asn) && up(a)).map(|x| *x.0).max();
        Ok(r.gateways.iter().copied().chain([from]).find(up).or(near))
    }

    fn msdp_sa(&mut self, from: IpAddr, rp: IpAddr, entries: Vec<(IpAddr, IpAddr)>) {
        let mesh = self.msdp.peers[&from].mesh.clone();
        let rpf = self.msdp_rpf(rp);
        if mesh.is_none() {
            match rpf {
                Ok(Some(a)) if a == from => {}
                Err(()) => {
                    if self.msdp.waiting.len() < MAX_WAITING {
                        self.msdp.waiting.push((from, rp, entries));
                    }
                    return;
                }
                _ => {
                    self.msdp.peers.get_mut(&from).expect("exists").rpf_failures += 1;
                    if self.conf.msdp.log_sources {
                        self.io.log(&format!("MSDP peer {from} is not RPF for {rp}"));
                    }
                    return;
                }
            }
        }
        let conf = self.msdp.peers[&from].conf.clone();
        let n = entries.len();
        let good: Vec<_> = match &conf.filter_in {
            Some(l) => entries.into_iter().filter(|(s, g)| self.filters.access_list(l, *s, *g) == Some(true)).collect(),
            None => entries,
        };
        self.msdp.peers.get_mut(&from).expect("exists").filtered_in += (n - good.len()) as u32;
        for (s, g) in &good {
            self.msdp_learn(from, rp, *s, *g, conf.limit);
        }
        // Pass it on to those that do not get it on their own.
        let rpf = rpf.ok().flatten();
        let other = |x: &(&IpAddr, &Peer)| {
            *x.0 != from && x.1.state == PeerState::Established && Some(*x.0) != rpf && (mesh.is_none() || x.1.mesh != mesh)
        };
        let to: Vec<IpAddr> = self.msdp.peers.iter().filter(other).map(|x| *x.0).collect();
        to.into_iter().for_each(|a| self.msdp_send_sa(a, rp, &good));
    }

    fn msdp_learn(&mut self, from: IpAddr, rp: IpAddr, s: IpAddr, g: IpAddr, limit: Option<u32>) {
        let expires = self.now + SA_HOLD;
        let old = self.msdp.sources.get(&(g, s)).and_then(|x| x.peer);
        if old != Some(from) {
            if limit.is_some_and(|l| self.msdp.peers[&from].sources >= l) {
                if self.conf.msdp.log_sources {
                    self.io.log(&format!("MSDP peer {from} reject SA ({s},{g}): limit reached"));
                }
                return;
            }
            self.msdp.peers.get_mut(&from).expect("exists").sources += 1;
            self.msdp_forget_peer(old);
        }
        let now = self.now;
        let x = self.msdp.sources.entry((g, s)).or_insert(Sa { rp, peer: None, local: false, since: now, expires });
        (x.peer, x.expires, x.rp) = (Some(from), expires, rp);
        if old.is_none() {
            if self.conf.msdp.log_sources {
                self.io.log(&format!("MSDP SA ({s},{g}) added by peer"));
            }
            self.msdp.groups.insert(g);
        }
        if self.msdp.expire_at == 0 {
            self.msdp.expire_at = expires;
        }
    }

    fn msdp_forget_peer(&mut self, a: Option<IpAddr>) {
        if let Some(p) = a.and_then(|a| self.msdp.peers.get_mut(&a)) {
            p.sources = p.sources.saturating_sub(1);
        }
    }

    /// Entries for one peer and RP, in as few messages as possible.
    fn msdp_send_sa(&mut self, a: IpAddr, rp: IpAddr, l: &[(IpAddr, IpAddr)]) {
        let p = &self.msdp.peers[&a];
        let good: Vec<(IpAddr, IpAddr)> = match p.conf.filter_out.clone() {
            Some(f) => l.iter().filter(|(s, g)| self.filters.access_list(&f, *s, *g) == Some(true)).copied().collect(),
            None => l.to_vec(),
        };
        self.msdp.peers.get_mut(&a).expect("exists").filtered_out += (l.len() - good.len()) as u32;
        for c in good.chunks(MAX_ENTRIES) {
            self.msdp_send(a, &Msdp::SourceActive { rp, entries: c.to_vec() });
        }
    }

    fn msdp_originator(&self, g: IpAddr) -> Option<IpAddr> {
        self.conf.msdp.originator.or_else(|| self.groups.get(&g).and_then(|e| e.rp).or_else(|| self.rp_for(g)))
    }

    /// Tell peers all sources of our own.
    fn msdp_advertise(&mut self, to: &[IpAddr]) {
        let mut l: BTreeMap<IpAddr, Vec<(IpAddr, IpAddr)>> = BTreeMap::new();
        for ((g, s), _) in self.msdp.sources.iter().filter(|x| x.1.local) {
            if let Some(rp) = self.msdp_originator(*g) {
                l.entry(rp).or_default().push((*s, *g));
            }
        }
        for a in to {
            l.iter().for_each(|(rp, l)| self.msdp_send_sa(*a, *rp, l));
        }
    }

    fn msdp_established(&self) -> Vec<IpAddr> {
        self.msdp.peers.iter().filter(|p| p.1.state == PeerState::Established).map(|p| *p.0).collect()
    }

    /// A source has become one that we have to announce, or is no more.
    pub(super) fn msdp_local(&mut self, s: IpAddr, g: IpAddr, on: bool) {
        let old = self.msdp.sources.get(&(g, s)).is_some_and(|x| x.local);
        if old == on {
            return;
        }
        if self.conf.msdp.log_sources {
            self.io.log(&format!("MSDP SA ({s},{g}) {} locally", if on { "added" } else { "removed" }));
        }
        if !on {
            let x = self.msdp.sources.get_mut(&(g, s)).expect("it was");
            x.local = false;
            if x.peer.is_none() {
                self.msdp.sources.remove(&(g, s));
            }
            return;
        }
        let Some(rp) = self.msdp_originator(g) else { return };
        let now = self.now;
        self.msdp.sources.entry((g, s)).or_insert(Sa { rp, peer: None, local: false, since: now, expires: 0 }).local = true;
        for a in self.msdp_established() {
            self.msdp_send_sa(a, rp, &[(s, g)]);
        }
    }

    /// Join the sources of other RPs as long as there are receivers for the group.
    pub(super) fn msdp_groups(&mut self) {
        for (rp, _) in self.msdp.waiting.iter().map(|w| (w.1, 0)).collect::<BTreeMap<_, _>>() {
            if self.routes.get(&rp).is_some_and(|r| r.route.is_some()) {
                let (now, later) = std::mem::take(&mut self.msdp.waiting).into_iter().partition(|w| w.1 == rp);
                self.msdp.waiting = later;
                for (from, rp, l) in now {
                    if self.msdp.peers.get(&from).is_some_and(|p| p.state == PeerState::Established) {
                        self.msdp_sa(from, rp, l);
                    }
                }
            }
        }
        for g in std::mem::take(&mut self.msdp.groups) {
            let on = self.groups.get(&g).is_some_and(|e| e.rp_is_me && e.star.as_ref().is_some_and(|s| s.olist != 0));
            let (low, high) = (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::BROADCAST.into());
            let known: BTreeSet<IpAddr> = if on { self.msdp.sources.range((g, low)..=(g, high)).filter(|x| x.1.peer.is_some()).map(|x| x.0 .1).collect() } else { BTreeSet::new() };
            for s in &known {
                if !self.find(*s, g).is_some_and(|x| x.msdp) {
                    self.sg(*s, g).msdp = true;
                    self.touch(*s, g);
                }
            }
            if let Some(e) = self.groups.get_mut(&g) {
                for (s, x) in e.sources.iter_mut().filter(|(s, x)| x.msdp && !known.contains(s)) {
                    x.msdp = false;
                    x.mark(*s, g, &mut self.dirty);
                }
            }
        }
    }

    pub(super) fn msdp_timer(&mut self) {
        self.msdp.queued = 0;
        let now = self.now;
        let due = |t: Ms| t != 0 && t <= now;
        for a in self.msdp.peers.keys().copied().collect::<Vec<_>>() {
            let p = &self.msdp.peers[&a];
            if due(p.hold_at) {
                self.msdp_reset(a, "ht-expired");
                continue;
            }
            if due(p.ka_at) {
                self.msdp_send(a, &Msdp::KeepAlive);
            }
            if due(self.msdp.peers[&a].retry_at) {
                self.io.msdp_close(a);
                self.msdp_start(a);
            }
        }
        if due(self.msdp.expire_at) {
            let gone: Vec<_> = self.msdp.sources.iter().filter(|x| x.1.peer.is_some() && x.1.expires <= now).map(|x| *x.0).collect();
            for k in gone {
                let x = self.msdp.sources.get_mut(&k).expect("exists");
                let from = x.peer.take();
                if !x.local {
                    self.msdp.sources.remove(&k);
                }
                self.msdp_forget_peer(from);
                self.msdp.groups.insert(k.0);
                if self.conf.msdp.log_sources {
                    self.io.log(&format!("MSDP SA ({},{}) peer reference removed", k.1, k.0));
                }
            }
            let next = self.msdp.sources.values().filter(|x| x.peer.is_some()).map(|x| x.expires).min();
            // Many together, not each on its own.
            self.msdp.expire_at = next.map_or(0, |t| t.max(now + 1000));
        }
        if due(self.msdp.adv_at) {
            self.msdp.adv_at = now + ADVERTISE;
            let to = self.msdp_established();
            self.msdp_advertise(&to);
            let old: Vec<IpAddr> = self.msdp.rps.iter().filter(|x| *x.1 + SA_HOLD < now).map(|x| *x.0).collect();
            for rp in old {
                self.msdp.rps.remove(&rp);
                self.untrack(rp);
            }
        }
        self.msdp_arm();
    }

    pub(super) fn msdp_arm(&mut self) {
        let m = &mut self.msdp;
        let t = m.peers.values().flat_map(|p| [p.ka_at, p.hold_at, p.retry_at]).chain([m.adv_at, m.expire_at]).filter(|t| *t != 0).min();
        if let Some(t) = t {
            if m.queued == 0 || t < m.queued {
                m.queued = t;
                self.at(t, Key::Msdp);
            }
        }
    }

    /// `clear ip msdp peer`
    pub fn msdp_clear(&mut self, a: IpAddr) {
        if self.msdp.peers.get(&a).is_some_and(|p| p.state != PeerState::Inactive) {
            self.msdp_stop(a, "clear");
            self.msdp_start(a);
            self.msdp_arm();
        }
    }
}
