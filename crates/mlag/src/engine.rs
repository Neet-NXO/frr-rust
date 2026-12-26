//! Decides who does what. All input comes through methods, with the time; what is to be done
//! is in [`Engine::out`].
//!
//! What can be known about the other router, see [`Verdict`]:
//!
//! * There is a session, and the peer link works: both serve all hosts.
//! * It is there, but the peer link does not work, or the two do not understand each other:
//!   the secondary takes its bonds down.
//! * It is gone: this router carries on alone.
//!
//! A session that has ended says little by itself. It may be the link, the router, or just
//! the process, which will be back in a moment. So everything stays as it is until either
//! something has been heard over the backup address, or nothing for the hold time.

use crate::config::{show_mac, Config, Pair as PairConfig};
use crate::handover::{maybe_pairs, pairs, At, Known};
use crate::wire::{Bond, Hello, Leaving, Message, State, Way, BATCH, MAJOR};
use mlag_api::{Entry, EntryKey, Pair, Role};
use module_api::handover::{maybe_time, time};
use module_api::{info, warn};
use rib_api::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[cfg(test)]
pub mod state;

/// A router whose process ends while its kernel goes on is waited for.
const BACK: Duration = Duration::from_secs(120);
/// PIM that ends is often back soon.
pub const PIM_GRACE: Duration = Duration::from_secs(10);
/// Neighbors are hints; older ones are of no use.
const NEIGHBOR_AGE: Duration = Duration::from_secs(600);

pub type HostKey = (u16, Mac);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing is known yet.
    #[default]
    Unknown,
    Together,
    /// The other router is there, but we cannot work together.
    Apart,
    Alone,
}

#[derive(Debug, PartialEq)]
#[cfg_attr(test, derive(Clone))]
pub enum Out {
    Send(Message),
    /// End the session.
    Close(String),
    Setup(Option<MlagSetup>),
    Peer(MlagPeer),
    /// For PIM (IPv6 or not).
    Pair(bool, Option<Pair>),
    Entry(bool, EntryKey, Option<Entry>),
    /// Find out at once whether the backup address answers.
    Probe,
    /// The addresses that tunnels have by themselves are worth remembering.
    Own(BTreeMap<String, IpAddr>),
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(Clone))]
pub struct Session {
    pub hello: Hello,
    #[serde(with = "time")]
    pub since: Instant,
    #[serde(with = "time")]
    pub heard: Instant,
    #[serde(with = "time")]
    sent: Instant,
    /// It has told all its hosts, and we ours.
    pub synced: bool,
    pub told: bool,
    /// It has not told its bonds yet.
    new: bool,
    /// Our bonds that were up when it began, and since when.
    #[serde(with = "pairs")]
    bonds: BTreeMap<u16, u32>,
}

/// One of our bonds.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default)]
struct Own {
    up: bool,
    seq: u32,
    /// The state for which the other router has confirmed that its filter is closed.
    acked: Option<u32>,
}

/// PIM for one address family, here and there.
#[derive(Serialize, Deserialize, Default)]
#[cfg_attr(test, derive(Clone))]
pub struct Family {
    /// Connected, and has told everything since then.
    here: bool,
    pub complete: bool,
    /// Not (or no longer) there since then.
    #[serde(with = "maybe_time")]
    gone_at: Option<Instant>,
    #[serde(with = "pairs")]
    pub ours: BTreeMap<EntryKey, Entry>,
    /// Not repeated since PIM is back.
    old: BTreeSet<EntryKey>,
    pending: BTreeSet<EntryKey>,
    /// What this session was told about it.
    told: Option<bool>,
    #[serde(with = "pairs")]
    pub theirs: BTreeMap<EntryKey, Entry>,
    /// Not repeated in this session.
    their_old: BTreeSet<EntryKey>,
    /// Whether PIM runs there, if that has been told.
    pub their_up: Option<bool>,
    #[serde(skip)]
    sent: Option<Option<Pair>>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default)]
#[serde(default)]
pub struct Stats {
    pub sessions: u32,
    pub losses: u32,
    pub received: u64,
    pub unknown: u64,
    pub backup_sent: u64,
    pub backup_received: u64,
    pub refused: u64,
    pub hosts_sent: u64,
    pub hosts_received: u64,
    pub neighbors_sent: u64,
    pub neighbors_received: u64,
    pub entries_sent: u64,
    pub entries_received: u64,
    pub role_changes: u32,
}

/// Something about the two configurations that does not fit.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// The two cannot serve hosts at the same time.
    pub fatal: bool,
    /// Only about this bond.
    pub bond: Option<u16>,
    pub text: String,
}

/// The names of its fields, and of those of its parts, are what the next version reads and
/// what this one reads of the last (see [`crate::handover`]). More can be added with
/// `#[serde(default)]`.
#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(Clone))]
pub struct Engine {
    #[serde(skip)]
    pub conf: Config,
    me: Option<Mac>,
    pub instance: u64,
    #[serde(with = "time")]
    started: Instant,
    /// The previous process has not ended in good order.
    restarted: bool,
    pub ports: Option<MlagPorts>,
    #[serde(with = "time")]
    ports_at: Instant,
    pub session: Option<Session>,
    #[serde(with = "time")]
    lost_at: Instant,
    /// Since then the peer link works.
    #[serde(with = "time")]
    link_at: Instant,
    /// The process of the other router that was heard last, and since when over the backup
    /// address, if it was heard there before there was a session.
    known: u64,
    #[serde(with = "time")]
    back_at: Instant,
    pub lost_why: String,
    farewell: Option<Leaving>,
    pub backup: Option<At<Hello>>,
    /// Somebody at the other end that we cannot talk to, and why.
    pub refused: Option<At<(Hello, String)>>,
    pub verdict: Verdict,
    pub role: Role,
    /// Has begun to serve hosts.
    pub serving: bool,
    /// Was held down, and waits for the hosts of the other router.
    rejoin: bool,
    #[serde(with = "pairs")]
    bonds: BTreeMap<u16, Own>,
    pub peer_state: Option<State>,
    #[serde(with = "maybe_pairs")]
    pub peer_bonds: Option<BTreeMap<u16, Bond>>,
    /// To be confirmed when this setup is in effect.
    owed: Vec<(u64, u16, u32)>,
    setup: Option<MlagSetup>,
    /// Setups of this process have higher numbers, those of previous ones lower.
    first: u64,
    applied: u64,
    pub filter_error: Option<String>,
    told_state: Option<State>,
    told_bonds: Option<Vec<Bond>>,
    /// Bonds for which our filter is closed now.
    shut: BTreeSet<u16>,
    #[serde(with = "pairs")]
    pub hosts: BTreeMap<HostKey, (MlagPlace, u32)>,
    #[serde(with = "pairs")]
    pub peer_hosts: BTreeMap<HostKey, (MlagPlace, u32)>,
    peer_old: BTreeSet<HostKey>,
    #[serde(with = "pairs")]
    neighbors: BTreeMap<(u16, IpAddr), At<MlagNews>>,
    #[serde(with = "pairs")]
    pending_hosts: BTreeMap<HostKey, MlagNews>,
    #[serde(with = "pairs")]
    pending_neighbors: BTreeMap<(u16, IpAddr), MlagNews>,
    /// The RIB and PIM know that the other router is gone.
    forgotten: bool,
    /// By IPv6 or not.
    pub pim: [Family; 2],
    /// Tunnels and the address that they have by themselves.
    pub own: BTreeMap<String, IpAddr>,
    /// Of this router.
    addresses: Vec<IpAddr>,
    pub stats: Stats,
    #[serde(skip)]
    pub out: Vec<Out>,
    conflicts_logged: Vec<Conflict>,
}

/// The one of two that is the primary: whoever is it already, or else that with the lower
/// priority or address. Both come to the same result.
pub fn elect(a: &Hello, b: &Hello) -> bool {
    match (a.role == Role::Primary, b.role == Role::Primary) {
        (true, false) => true,
        (false, true) => false,
        _ => (a.priority, a.id) < (b.priority, b.id),
    }
}

impl Engine {
    /// `restarted`: the process follows one that has crashed or was restarted.
    pub fn new(instance: u64, first: u64, restarted: bool, own: BTreeMap<String, IpAddr>, now: Instant) -> Engine {
        Engine {
            conf: Config::default(), me: None, instance, started: now, restarted, ports: None, ports_at: now, session: None, lost_at: now, link_at: now, known: 0, back_at: now, lost_why: String::new(),
            farewell: None, backup: None, refused: None, verdict: Verdict::Unknown, role: Role::None, serving: false, rejoin: false, bonds: BTreeMap::new(),
            peer_state: None, peer_bonds: None, owed: vec![], setup: None, first, applied: 0, filter_error: None, told_state: None, told_bonds: None, shut: BTreeSet::new(),
            hosts: BTreeMap::new(), peer_hosts: BTreeMap::new(), peer_old: BTreeSet::new(), neighbors: BTreeMap::new(), pending_hosts: BTreeMap::new(),
            pending_neighbors: BTreeMap::new(), forgotten: true, pim: [0, 1].map(|_| Family { gone_at: Some(now), ..Family::default() }), own, addresses: vec![], stats: Stats::default(), out: vec![], conflicts_logged: vec![],
        }
    }

    fn pair(&self) -> Option<&PairConfig> {
        self.conf.pair.as_ref().filter(|_| self.missing().is_none())
    }
    /// What has to be configured before anything can work.
    pub fn missing(&self) -> Option<&'static str> {
        let p = self.conf.pair.as_ref()?;
        if p.peer_link.is_none() { Some("no peer-link") } else if p.system_mac.is_none() { Some("no system-mac") } else { None }
    }
    fn hold_time(&self) -> Duration {
        let theirs = self.peer_state.as_ref().map_or(0, |s| s.interval);
        self.conf.pair.as_ref().map_or(Duration::from_secs(5), |p| p.hold).max(3 * Duration::from_millis(theirs.min(60_000) as u64))
    }
    pub fn since(&self) -> Instant {
        self.started
    }

    /// What we say first. The caller sets the rest.
    pub fn hello(&self, way: Way) -> Option<Hello> {
        let p = self.pair()?;
        Some(Hello { way, major: MAJOR, id: self.me?, system: p.system_mac?, priority: p.priority, role: self.role, instance: self.instance, nonce: [0; 16], seq: 0, echo: (0, 0) })
    }

    // ---- another process ----

    /// One that goes on for the engine of another process, with the same configuration.
    pub(crate) fn takes_over(mut self, conf: Config, now: Instant) -> Engine {
        self.conf = conf;
        // PIM has to connect to this one.
        for f in self.pim.iter_mut().filter(|f| f.here) {
            (f.here, f.complete, f.gone_at) = (false, false, Some(now));
        }
        self.tell_pim(now);
        self
    }

    /// What has changed here since the engine was handed over. `now`: the RIB has told
    /// everything that had happened by then.
    pub(crate) fn catch_up(&mut self, k: Known, now: Instant) {
        if let Some(p) = k.ports {
            self.ports(p, now);
        }
        let gone = self.hosts.keys().filter(|h| !k.hosts.contains_key(h));
        let mut news: Vec<MlagNews> = gone.map(|h| MlagNews::Host { vlan: h.0, mac: h.1, at: None, failed: false }).collect();
        news.extend(k.hosts.into_iter().filter(|(h, n)| !matches!(n, MlagNews::Host { at, .. } if self.hosts.get(h) == at.as_ref())).map(|n| n.1));
        // Also what is the same: it may be the answer to a question of the other router.
        news.extend(k.neighbors.into_iter().filter(|(i, n)| k.since.is_none_or(|t| n.0 >= t) || self.neighbors.get(i).is_none_or(|o| o.1 != n.1)).map(|n| n.1 .1));
        news.extend(k.asked.into_values().filter(|n| k.since.is_none_or(|t| n.0 >= t)).map(|n| n.1));
        self.news(news, now);
        if let Some((generation, error)) = k.applied {
            self.applied(generation, error, now);
        }
    }

    /// When the other router is to get the next sign of life.
    pub(crate) fn alive_at(&self) -> Option<Instant> {
        Some(self.session.as_ref()?.sent + self.conf.pair.as_ref()?.keepalive)
    }

    // ---- input ----

    pub fn configure(&mut self, c: Config, now: Instant) {
        if c == self.conf {
            return;
        }
        self.conf = c;
        self.settle(now);
    }

    /// The address of our end of the peer link.
    pub fn identity(&mut self, me: Option<Mac>, now: Instant) {
        if self.me != me {
            self.me = me;
            if self.session.is_some() {
                self.out.push(Out::Close("our own address has changed".into()));
            }
            self.settle(now);
        }
    }

    /// All that this router has, except those that every one has.
    pub fn addresses(&mut self, a: Vec<IpAddr>, now: Instant) {
        if self.addresses != a {
            self.addresses = a;
            self.settle(now);
        }
    }

    pub fn ports(&mut self, p: MlagPorts, now: Instant) {
        if self.ports.is_none() {
            self.ports_at = now.checked_sub(Duration::from_secs(p.age)).unwrap_or(now);
            // Bonds that were in service when the previous process ended still are.
            let ours = self.conf.pair.as_ref().and_then(|c| c.system_mac);
            let bonds = p.bonds.iter().filter_map(|b| b.bond.filter(|b| b.enabled));
            if !self.serving && bonds.clone().any(|b| ours.is_some() && b.system == ours || self.restarted && !b.lacp) {
                info!("bonds are in service already");
                self.serving = true;
            }
        }
        let anycast = self.conf.pair.as_ref().and_then(|c| c.anycast);
        let known: Vec<(String, IpAddr)> = p.bridge.iter().flat_map(|b| &b.tunnels).filter(|t| Some(t.1) != anycast).cloned().collect();
        let mut own = self.own.clone();
        own.extend(known);
        if own != self.own {
            self.own = own.clone();
            self.out.push(Out::Own(own));
        }
        let was = self.link_up();
        self.ports = Some(p);
        if !was && self.link_up() {
            self.link_at = now;
        }
        if was && !self.link_up() && self.session.is_some() {
            // Also the case if the other router has lost its power. It must not cost hosts both
            // their links, so this waits for an answer over the backup address.
            let why = "the peer link is down";
            self.out.push(Out::Close(why.into()));
            self.closed(why, now);
        }
        self.settle(now);
    }

    pub fn applied(&mut self, generation: u64, error: Option<String>, now: Instant) {
        self.applied = generation;
        if self.filter_error != error {
            if let Some(e) = &error {
                warn!("frames from the other router cannot be kept from bonds that it serves itself: {e}");
            }
            self.filter_error = error;
        }
        if let Some(s) = self.setup.as_ref().filter(|s| s.generation <= generation) {
            self.shut = s.bonds.iter().filter(|b| b.shared && self.filter_error.is_none()).map(|b| b.id).collect();
        }
        self.settle(now);
    }

    /// Hosts here have changed.
    pub fn news(&mut self, all: Vec<MlagNews>, now: Instant) {
        for n in all {
            match n {
                MlagNews::Host { vlan, mac, at, .. } => {
                    match at {
                        Some(p) => self.hosts.insert((vlan, mac), p),
                        None => self.hosts.remove(&(vlan, mac)),
                    };
                    if self.session.is_some() {
                        self.pending_hosts.insert((vlan, mac), n);
                    }
                }
                MlagNews::Neighbor { vlan, ip, .. } => {
                    self.neighbors.insert((vlan, ip), At(now, n));
                    if self.session.is_some() {
                        self.pending_neighbors.insert((vlan, ip), n);
                    }
                }
                MlagNews::Ask { vlan, ip } => {
                    if self.session.is_some() {
                        self.pending_neighbors.entry((vlan, ip)).or_insert(n);
                    }
                }
            }
        }
    }

    /// Whether we would talk to this one. If not, it is remembered that somebody is there.
    pub fn accept(&mut self, h: &Hello, trusted: bool, now: Instant) -> Result<(), String> {
        let Some(me) = self.me else { return Err("the peer link has no address yet".into()) };
        let why = if !trusted {
            "the other router has another password, or none"
        } else if h.major != MAJOR {
            "the other router speaks another version of the protocol"
        } else if h.id == me {
            "the other router has the same MAC address on the peer link"
        } else {
            return Ok(());
        };
        self.stats.refused += 1;
        if self.refused.as_ref().is_none_or(|r| r.1 .1 != why) {
            warn!("{why}");
        }
        self.refused = Some(At(now, (*h, why.into())));
        self.settle(now);
        Err(why.into())
    }

    /// A session has begun. `ours`: what we have said for it.
    pub fn opened(&mut self, ours: &Hello, theirs: Hello, now: Instant) {
        info!("session with {}", show_mac(&theirs.id));
        self.stats.sessions += 1;
        let bonds = self.bonds.iter().filter(|b| b.1.up).map(|(i, b)| (*i, b.seq)).collect();
        self.known = theirs.instance;
        self.session = Some(Session { hello: theirs, since: now, heard: now, sent: now, synced: false, told: false, new: true, bonds });
        (self.farewell, self.refused, self.forgotten) = (None, None, false);
        (self.told_state, self.told_bonds) = (None, None);
        self.owed.clear();
        self.set_role(if elect(ours, &theirs) { Role::Primary } else { Role::Secondary });
        self.out.push(Out::Peer(MlagPeer::Begin));
        self.peer_old = self.peer_hosts.keys().copied().collect();
        self.pending_hosts = self.hosts.iter().map(|(k, at)| (*k, MlagNews::Host { vlan: k.0, mac: k.1, at: Some(*at), failed: false })).collect();
        self.pending_neighbors = self.neighbors.iter().map(|(k, n)| (*k, n.1)).collect();
        for f in &mut self.pim {
            f.pending = f.ours.keys().cloned().collect();
            f.their_old = f.theirs.keys().cloned().collect();
            f.told = None;
        }
        self.settle(now);
    }

    pub fn closed(&mut self, why: &str, now: Instant) {
        if self.session.take().is_none() {
            return;
        }
        warn!("the session has ended: {why}");
        self.stats.losses += 1;
        self.lost_why = why.into();
        self.lost_at = now;
        self.pending_hosts.clear();
        self.pending_neighbors.clear();
        self.out.push(Out::Probe);
        self.settle(now);
    }

    /// The other router was heard over its backup address, and it hears us.
    pub fn backup_heard(&mut self, h: Hello, now: Instant) {
        if self.known != h.instance {
            (self.known, self.back_at) = (h.instance, now);
        }
        self.backup = Some(At(now, h));
        self.settle(now);
    }

    pub fn message(&mut self, m: Option<Message>, now: Instant) {
        let Some(s) = &mut self.session else { return };
        s.heard = now;
        self.stats.received += 1;
        let Some(m) = m else {
            self.stats.unknown += 1;
            return;
        };
        match m {
            Message::Alive => return,
            Message::State(s) => self.peer_state = Some(s),
            Message::Bonds(b) => {
                let b: BTreeMap<u16, Bond> = b.into_iter().map(|b| (b.id, b)).collect();
                // Another process counts anew.
                let old = self.peer_bonds.replace(b).filter(|_| !std::mem::replace(&mut s.new, false));
                let new: Vec<(u16, u32)> = self.peer_bonds.iter().flatten().filter(|(i, b)| b.up && old.as_ref().and_then(|o| o.get(i)).is_none_or(|o| (o.up, o.seq) != (b.up, b.seq))).map(|(i, b)| (*i, b.seq)).collect();
                self.settle(now);
                // Confirmed as soon as our filter is closed for them.
                let g = self.setup.as_ref().map_or(0, |s| s.generation);
                self.owed.extend(new.into_iter().map(|(i, seq)| (g, i, seq)));
            }
            Message::Closed(l) => {
                for (i, seq) in l {
                    if let Some(b) = self.bonds.get_mut(&i).filter(|b| b.seq == seq) {
                        b.acked = Some(seq);
                    }
                }
            }
            Message::Shut(l) => {
                // It has said so before it could hear that one is down.
                for i in l {
                    if let Some(b) = self.bonds.get_mut(&i).filter(|b| s.bonds.get(&i) == Some(&b.seq)) {
                        b.acked = Some(b.seq);
                    }
                }
            }
            Message::Hosts(l) => {
                for n in &l {
                    match n {
                        MlagNews::Host { vlan, mac, at, .. } => {
                            self.stats.hosts_received += 1;
                            self.peer_old.remove(&(*vlan, *mac));
                            match at {
                                Some(p) => self.peer_hosts.insert((*vlan, *mac), *p),
                                None => self.peer_hosts.remove(&(*vlan, *mac)),
                            };
                        }
                        _ => self.stats.neighbors_received += 1,
                    }
                }
                self.out.push(Out::Peer(MlagPeer::News(l)));
                return;
            }
            Message::Complete => {
                s.synced = true;
                for k in std::mem::take(&mut self.peer_old) {
                    self.peer_hosts.remove(&k);
                }
                self.out.push(Out::Peer(MlagPeer::Complete));
            }
            Message::Entries(v6, l) => {
                let f = &mut self.pim[v6 as usize];
                for (k, e) in l {
                    self.stats.entries_received += 1;
                    f.their_old.remove(&k);
                    let old = match e {
                        Some(e) => f.theirs.insert(k.clone(), e),
                        None => f.theirs.remove(&k),
                    };
                    if old != e {
                        self.out.push(Out::Entry(v6, k, e));
                    }
                }
                return;
            }
            Message::Pim(v6, up) => {
                let f = &mut self.pim[v6 as usize];
                f.their_up = Some(up);
                let gone = if up { std::mem::take(&mut f.their_old) } else { f.theirs.keys().cloned().collect() };
                for k in gone {
                    f.theirs.remove(&k);
                    self.out.push(Out::Entry(v6, k, None));
                }
            }
            Message::Bye(l) => {
                if l == Leaving::Elect {
                    self.set_role(Role::None);
                }
                if matches!(l, Leaving::Down | Leaving::Removed) {
                    self.peer_bonds.iter_mut().flatten().for_each(|b| b.1.up = false);
                }
                self.farewell = Some(l);
                self.out.push(Out::Close(match l {
                    Leaving::Back => "the other router starts again",
                    Leaving::Elect => "roles are elected anew",
                    Leaving::Down => "the other router ends",
                    Leaving::Removed => "the other router is no longer one of a pair",
                }.into()));
            }
        }
        self.settle(now);
    }

    // ---- PIM ----

    pub fn pim_connected(&mut self, v6: bool, now: Instant) {
        let f = &mut self.pim[v6 as usize];
        (f.here, f.complete, f.gone_at) = (true, false, None);
        f.old = f.ours.keys().cloned().collect();
        let sent = f.sent.clone().flatten();
        self.out.push(Out::Pair(v6, sent));
        self.out.extend(self.pim[v6 as usize].theirs.iter().map(|(k, e)| Out::Entry(v6, k.clone(), Some(*e))));
        self.settle(now);
    }
    pub fn pim_gone(&mut self, v6: bool, now: Instant) {
        let f = &mut self.pim[v6 as usize];
        (f.here, f.complete, f.gone_at) = (false, false, Some(now));
        self.settle(now);
    }
    pub fn pim_entry(&mut self, v6: bool, k: EntryKey, e: Option<Entry>) {
        let f = &mut self.pim[v6 as usize];
        f.old.remove(&k);
        let old = match e {
            Some(e) => f.ours.insert(k.clone(), e),
            None => f.ours.remove(&k),
        };
        if old != e && self.session.is_some() {
            f.pending.insert(k);
        }
    }
    pub fn pim_complete(&mut self, v6: bool, now: Instant) {
        self.pim[v6 as usize].complete = true;
        self.pim_forget_old(v6);
        self.settle(now);
    }
    fn pim_forget_old(&mut self, v6: bool) {
        let f = &mut self.pim[v6 as usize];
        for k in std::mem::take(&mut f.old) {
            if f.ours.remove(&k).is_some() {
                f.pending.insert(k);
            }
        }
    }

    // ---- decisions ----

    fn link_up(&self) -> bool {
        self.ports.as_ref().and_then(|p| p.peer_link.as_ref()).is_some_and(|l| l.up && l.bridged)
    }

    /// What is known about the other router now, and when that may change without news.
    fn judge(&self, now: Instant) -> (Verdict, Option<Instant>) {
        if self.session.is_some() {
            return (if self.link_up() { Verdict::Together } else { Verdict::Apart }, None);
        }
        let hold = self.hold_time();
        // Two routers that start together need some time to find each other.
        let since = self.lost_at;
        let patience = if self.verdict == Verdict::Unknown { 2 * hold } else { hold };
        let refused = self.refused.as_ref().filter(|r| now < r.0 + patience).map(|r| r.0);
        let backup = self.backup.as_ref().filter(|b| b.0 > since && now < b.0 + hold).map(|b| b.0);
        if let Some(at) = refused.or(backup) {
            // Its process may just have been restarted, or the link been repaired.
            let since = since.max(self.link_at).max(self.back_at);
            let sure = refused.is_some() || !self.link_up() || now >= since + patience;
            let next = if sure { at + hold } else { since + patience };
            return (if sure { Verdict::Apart } else { self.verdict }, Some(next.min(at + hold)));
        }
        match self.farewell {
            Some(Leaving::Back | Leaving::Elect) if now < since + BACK => return (self.verdict, Some(since + BACK)),
            Some(Leaving::Down | Leaving::Removed) => return (Verdict::Alone, None),
            _ => {}
        }
        let blind = self.conf.pair.as_ref().is_some_and(|p| p.backup.is_none()) && !self.link_up() && self.verdict != Verdict::Unknown;
        if self.verdict == Verdict::Alone || blind || now >= since + patience {
            return (Verdict::Alone, None);
        }
        (self.verdict, Some(since + patience))
    }

    fn set_role(&mut self, r: Role) {
        if self.role != r {
            info!("this router is the {} now", match r {
                Role::Primary => "primary",
                Role::Secondary => "secondary",
                Role::None => "neither",
            });
            self.role = r;
            self.stats.role_changes += 1;
        }
    }

    /// What does not fit. Something is known about the other router only while there is a
    /// session, or was one.
    pub fn conflicts(&self) -> Vec<Conflict> {
        let mut v = vec![];
        let Some(p) = &self.conf.pair else { return v };
        let mut add = |fatal, bond, text: String| v.push(Conflict { fatal, bond, text });
        if let Some(w) = self.missing() {
            add(true, None, format!("{w}: nothing is done"));
            return v;
        }
        match self.ports.as_ref().map(|p| p.peer_link.as_ref()) {
            Some(None) => add(true, None, format!("there is no interface {}", p.peer_link.as_deref().unwrap_or(""))),
            Some(Some(l)) if !l.bridged => add(true, None, format!("the peer link {} is not a port of a bridge", l.name)),
            _ => {}
        }
        if p.backup.is_none() {
            add(false, None, "no backup-address: if the peer link fails, both routers go on by themselves".into());
        }
        if let Some(At(_, (_, why))) = &self.refused {
            add(true, None, why.clone());
        }
        if let Some(e) = &self.filter_error {
            add(true, None, format!("no packet filter ({e}): hosts would get frames twice"));
        }
        let bridge = self.ports.as_ref().and_then(|p| p.bridge.as_ref());
        if bridge.is_some_and(|b| !b.tunnels.is_empty()) && p.anycast.is_none() {
            add(false, None, "the bridge has VXLAN tunnels, but there is no vxlan anycast-address: hosts get flooded frames from them twice".into());
        }
        for (_, id) in self.conf.bonds.values() {
            let name = self.conf.bonds.iter().find(|b| b.1 .1 == *id).map_or("", |b| b.0);
            match self.port(*id) {
                None => add(false, Some(*id), format!("there is no interface {name}")),
                Some(b) if !b.bridged => add(false, Some(*id), format!("{name} is not a port of the bridge with the peer link")),
                Some(b) if b.segment => add(false, Some(*id), format!("{name} is an EVPN Ethernet segment as well (evpn mh); only one of the two can work")),
                Some(b) if b.bond.is_none() => add(false, Some(*id), format!("{name} is not a bond, so hosts cannot tell whether it is held down")),
                _ => {}
            }
        }
        let (Some(o), Some(m)) = (&self.peer_state, &self.told_state) else { return v };
        let show = |m: &Option<Mac>| m.as_ref().map_or("none".into(), show_mac);
        if o.system != m.system {
            add(true, None, format!("system-mac differs: {} here, {} there", show(&m.system), show(&o.system)));
        }
        if o.system_priority != m.system_priority {
            add(true, None, format!("system-priority differs: {} here, {} there", m.system_priority, o.system_priority));
        }
        let ip = |a: &Option<IpAddr>| a.map_or("none".to_string(), |a| a.to_string());
        if o.anycast != m.anycast {
            add(true, None, format!("vxlan anycast-address differs: {} here, {} there", ip(&m.anycast), ip(&o.anycast)));
        }
        if o.filtering != m.filtering {
            add(true, None, "only one of the bridges has VLAN filtering".into());
        }
        if o.no_filter {
            add(true, None, "the other router has no packet filter: hosts would get frames twice".into());
        }
        if o.vlans != m.vlans {
            add(false, None, format!("the peer link has other VLANs: {} here, {} there", ranges(&m.vlans), ranges(&o.vlans)));
        }
        let differ: Vec<String> = m.vnis.iter().filter(|x| !o.vnis.contains(x)).chain(o.vnis.iter().filter(|x| !m.vnis.contains(x))).map(|x| x.1.to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        if !differ.is_empty() {
            add(false, None, format!("only one router has these VXLAN networks, or in another VLAN: {}", differ.join(", ")));
        }
        let Some(theirs) = &self.peer_bonds else { return v };
        for b in self.told_bonds.iter().flatten() {
            let Some(t) = theirs.get(&b.id) else {
                add(false, Some(b.id), format!("the other router has no bond with number {}", b.id));
                continue;
            };
            if let (Some(x), Some(y)) = (b.partner, t.partner) {
                if self.strangers(b.id) {
                    add(false, Some(b.id), format!("bond {} leads to different hosts: {} here, {} there; each router serves its own", b.id, show_mac(&x), show_mac(&y)));
                }
            }
            if b.lacp != t.lacp {
                add(false, Some(b.id), format!("only one of the bonds with number {} uses LACP", b.id));
            }
            if b.mtu != t.mtu {
                add(false, Some(b.id), format!("the MTU of bond {} differs: {} here, {} there", b.id, b.mtu, t.mtu));
            }
            if b.vlans != t.vlans && o.filtering == m.filtering {
                add(false, Some(b.id), format!("bond {} has other VLANs: {} here, {} there", b.id, ranges(&b.vlans), ranges(&t.vlans)));
            }
        }
        for t in theirs.values().filter(|t| !self.conf.bonds.values().any(|b| b.1 == t.id)) {
            add(false, Some(t.id), format!("only the other router has a bond with number {} ({})", t.id, t.name));
        }
        v
    }

    pub fn port(&self, id: u16) -> Option<&MlagPort> {
        let name = self.conf.bonds.iter().find(|b| b.1 .1 == id)?.0;
        self.ports.as_ref()?.bonds.iter().find(|b| b.name == *name)
    }

    /// Do the bonds with this number lead to different hosts?
    fn strangers(&self, id: u16) -> bool {
        let here = self.port(id).and_then(|p| p.bond).filter(|b| b.lacp).and_then(|b| b.partner);
        let there = self.peer_bonds.as_ref().and_then(|b| b.get(&id)).filter(|b| b.lacp).and_then(|b| b.partner);
        here.zip(there).is_some_and(|(a, b)| a != b)
    }

    fn fatal(&self) -> bool {
        self.conflicts().iter().any(|c| c.fatal)
    }

    /// Why bonds are down.
    pub fn held(&self, now: Instant) -> Option<&'static str> {
        let p = self.conf.pair.as_ref()?;
        if p.shutdown {
            return Some("shutdown");
        }
        let second = self.role == Role::Secondary;
        match self.verdict {
            Verdict::Apart if second => return Some("no peer link"),
            Verdict::Together if second && self.fatal() => return Some("conflict"),
            _ => {}
        }
        if !self.serving {
            return Some(if self.delay_end().is_some_and(|t| t > now) { "startup-delay" } else { "startup" });
        }
        self.rejoin.then_some("synchronizing")
    }

    fn delay_end(&self) -> Option<Instant> {
        self.ports.as_ref()?;
        Some(self.ports_at + self.conf.pair.as_ref()?.startup_delay)
    }
    /// Until hosts are served.
    pub fn delay_left(&self, now: Instant) -> Option<Duration> {
        self.delay_end().filter(|_| !self.serving).map(|t| t.saturating_duration_since(now)).filter(|d| !d.is_zero())
    }

    fn decide(&mut self, now: Instant) {
        let (v, _) = self.judge(now);
        if v != self.verdict {
            match v {
                Verdict::Together => info!("the other router works together with this one"),
                Verdict::Apart if self.session.is_some() => warn!("the peer link does not work"),
                Verdict::Apart => warn!("the other router is there, but not over the peer link"),
                Verdict::Alone => warn!("the other router is gone; this one goes on alone"),
                Verdict::Unknown => {}
            }
            self.verdict = v;
        }
        match v {
            Verdict::Alone => self.set_role(Role::Primary),
            Verdict::Apart if self.session.is_none() => {
                // The later of the two sources.
                let r = self.refused.as_ref().map(|r| At(r.0, r.1 .0));
                let other = self.backup.into_iter().chain(r).max_by_key(|b| b.0).map(|b| b.1);
                if let (Some(me), Some(other)) = (self.hello(Way::Backup), other) {
                    self.set_role(if elect(&me, &other) { Role::Primary } else { Role::Secondary });
                }
            }
            _ => {}
        }
        if matches!(v, Verdict::Alone | Verdict::Apart) && !self.forgotten {
            // Hosts that it has heard are ours, or gone.
            self.forgotten = true;
            self.out.push(Out::Peer(MlagPeer::Lost));
            self.peer_hosts.clear();
            self.peer_old.clear();
        } else if v == Verdict::Together && self.forgotten && self.session.is_some() {
            // The link is back while the session has gone on.
            self.session.iter_mut().for_each(|s| s.synced = false);
            self.out.push(Out::Close("the peer link is back".into()));
        }
        if matches!(v, Verdict::Alone | Verdict::Apart) && self.session.is_none() {
            for v6 in [false, true] {
                let f = &mut self.pim[v6 as usize];
                (f.their_up, f.their_old) = (None, BTreeSet::new());
                self.out.extend(std::mem::take(&mut f.theirs).into_keys().map(|k| Out::Entry(v6, k, None)));
            }
        }
        let synced = v == Verdict::Together && self.session.as_ref().is_some_and(|s| s.synced);
        if v == Verdict::Apart && self.role == Role::Secondary {
            self.rejoin = true;
        } else if synced || v == Verdict::Alone || self.role == Role::Primary && v == Verdict::Apart {
            self.rejoin = false;
        }
        let ready = match v {
            Verdict::Together => synced,
            Verdict::Alone => true,
            Verdict::Apart => self.role == Role::Primary,
            Verdict::Unknown => false,
        };
        let fatal = v == Verdict::Together && self.role == Role::Secondary && self.fatal();
        if !self.serving && ready && !fatal && self.delay_end().is_some_and(|t| t <= now) {
            info!("this router serves hosts from now on");
            self.serving = true;
        }
    }

    /// Bring everything in line with what is known.
    fn settle(&mut self, now: Instant) {
        let Some(p) = self.pair().cloned() else {
            if self.setup.take().is_some() {
                self.out.push(Out::Setup(None));
            }
            if self.session.is_some() {
                self.out.push(Out::Send(Message::Bye(Leaving::Removed)));
                self.out.push(Out::Close("no longer configured".into()));
            }
            (self.verdict, self.role, self.serving, self.ports, self.bonds) = (Verdict::Unknown, Role::None, false, None, BTreeMap::new());
            self.tell_pim(now);
            return;
        };
        let bonds: Vec<(String, u16)> = self.conf.bonds.iter().map(|(n, b)| (n.clone(), b.1)).collect();
        let peer_link = p.peer_link.clone().unwrap_or_default();
        if self.ports.is_none() {
            let ask = MlagSetup { ask: true, peer_link, bonds: bonds.into_iter().map(|(name, id)| MlagBond { name, id, ..MlagBond::default() }).collect(), ..MlagSetup::default() };
            if self.setup.as_ref() != Some(&ask) {
                self.setup = Some(ask.clone());
                self.out.push(Out::Setup(Some(ask)));
            }
            return;
        }
        self.decide(now);

        // Our bonds.
        let mut own = BTreeMap::new();
        for (_, id) in &bonds {
            let up = self.port(*id).is_some_and(|b| b.up && b.bridged);
            let old = self.bonds.get(id).copied().unwrap_or_default();
            own.insert(*id, Own { up, seq: old.seq.wrapping_add((old.up != up) as u32), ..old });
        }
        self.bonds = own;

        let held = self.held(now);
        let second = self.role == Role::Secondary;
        let together = self.verdict == Verdict::Together;
        // The other router may have a closed filter all the time, but has not said so yet.
        let new = self.session.as_ref().is_some_and(|s| s.new);
        let quiet: BTreeSet<u16> = self.setup.iter().flat_map(|s| &s.bonds).filter(|b| b.quiet).map(|b| b.id).collect();
        let bonds = bonds.into_iter().map(|(name, id)| {
            let alone = self.strangers(id);
            // Unless we have been told, we take care not to send anything twice.
            let there = self.peer_bonds.as_ref().is_none_or(|b| b.get(&id).is_some_and(|b| b.up));
            let b = self.bonds[&id];
            let shared = there && !alone;
            MlagBond { name, id, hold: held.is_some(), shared, quiet: together && !alone && !(b.up && b.acked == Some(b.seq)) && (!new || !b.up || quiet.contains(&id)), alone }
        }).collect();
        let tunnels = self.serving && !p.shutdown && !(second && (self.verdict == Verdict::Apart || together && self.fatal()));
        let mut s = MlagSetup {
            generation: self.setup.as_ref().map_or(self.first, |s| s.generation.max(self.first)), ask: false, peer_link, system: p.system_mac.map(|m| (m, p.system_priority)), bonds,
            anycast: p.anycast.filter(|_| tunnels), own: self.own.iter().map(|(n, a)| (n.clone(), *a)).collect(), first: self.role == Role::Primary,
        };
        self.shut.retain(|i| s.bonds.iter().any(|b| b.id == *i && b.shared));
        if self.setup.as_ref() != Some(&s) {
            s.generation += 1;
            self.setup = Some(s.clone());
            self.out.push(Out::Setup(Some(s)));
        }
        let conflicts = self.conflicts();
        if self.conflicts_logged != conflicts {
            conflicts.iter().filter(|c| !self.conflicts_logged.contains(c)).for_each(|c| warn!("{}", c.text));
            self.conflicts_logged = conflicts;
        }
        if self.session.is_some() {
            self.tell_peer(&p);
        }
        self.tell_pim(now);
    }

    fn tell_peer(&mut self, p: &PairConfig) {
        let ports = self.ports.clone().unwrap_or_default();
        let bridge = ports.bridge.unwrap_or_default();
        let s = State {
            system: p.system_mac, system_priority: p.system_priority, anycast: p.anycast, filtering: bridge.filtering, vlans: ports.peer_link.map_or(vec![], |l| l.vlans),
            vnis: bridge.vnis, tunnels: !bridge.tunnels.is_empty(), no_filter: self.filter_error.is_some(), serving: self.serving, interval: p.keepalive.as_millis() as u32,
            addresses: self.addresses.clone(),
        };
        if self.told_state.as_ref() != Some(&s) {
            self.told_state = Some(s.clone());
            self.out.push(Out::Send(Message::State(s)));
        }
        let bonds: Vec<Bond> = self.bonds.iter().map(|(id, b)| {
            let port = self.port(*id).cloned().unwrap_or_default();
            let lacp = port.bond.unwrap_or_default();
            Bond { id: *id, name: port.name, up: b.up, seq: b.seq, lacp: lacp.lacp, partner: lacp.partner, mtu: port.mtu, vlans: port.vlans }
        }).collect();
        if self.told_bonds.is_none() {
            self.out.push(Out::Send(Message::Shut(self.shut.iter().copied().collect())));
        }
        if self.told_bonds.as_ref() != Some(&bonds) {
            self.told_bonds = Some(bonds.clone());
            self.out.push(Out::Send(Message::Bonds(bonds)));
        }
        if self.filter_error.is_none() {
            let (applied, mut done) = (self.applied, vec![]);
            self.owed.retain(|(g, id, seq)| {
                let now = applied >= *g;
                if now {
                    done.push((*id, *seq));
                }
                !now
            });
            if !done.is_empty() {
                self.out.push(Out::Send(Message::Closed(done)));
            }
        }
    }

    fn tell_pim(&mut self, now: Instant) {
        for v6 in [false, true] {
            // An end that lasts.
            if self.pim[v6 as usize].gone_at.is_some_and(|t| now >= t + PIM_GRACE) {
                self.pim[v6 as usize].gone_at = None;
                self.pim[v6 as usize].old = self.pim[v6 as usize].ours.keys().cloned().collect();
                self.pim_forget_old(v6);
            }
            let p = self.conf.pair.as_ref().and_then(|p| {
                let anycast = p.anycast;
                let local = self.ports.as_ref().and_then(|p| p.bridge.as_ref()).and_then(|b| b.tunnels.iter().map(|t| t.1).find(|a| a.is_ipv6() == v6 && Some(*a) != anycast));
                let ready = self.verdict == Verdict::Together && self.pim[v6 as usize].their_up == Some(true);
                let peerlink = p.peer_interface.clone().or(p.peer_link.clone()).unwrap_or_default();
                // As long as nothing has been agreed upon, the primary alone forwards. Without the
                // link both do, each to its own hosts.
                let peer = match self.verdict {
                    Verdict::Together => self.pim[v6 as usize].their_up.is_some(),
                    Verdict::Apart => !self.link_up(),
                    _ => false,
                };
                (self.verdict != Verdict::Unknown).then_some(Pair { role: self.role, peer, ready, peerlink, local, anycast: anycast.filter(|a| a.is_ipv6() == v6), addresses: self.peer_state.as_ref().map_or(vec![], |s| s.addresses.iter().filter(|a| a.is_ipv6() == v6).copied().collect()) })
            });
            let f = &mut self.pim[v6 as usize];
            if f.sent.as_ref() != Some(&p) {
                f.sent = Some(p.clone());
                if f.here {
                    self.out.push(Out::Pair(v6, p));
                }
            }
        }
    }

    // ---- the session ----

    /// What else there is to say, as much as fits into some messages.
    pub fn fill(&mut self) -> Vec<Message> {
        let mut v = vec![];
        let Some(s) = &mut self.session else { return v };
        while v.len() < 8 {
            let mut l = vec![];
            while l.len() < BATCH {
                if let Some((_, n)) = self.pending_hosts.pop_first() {
                    self.stats.hosts_sent += 1;
                    l.push(n);
                } else if let Some((_, n)) = self.pending_neighbors.pop_first() {
                    self.stats.neighbors_sent += 1;
                    l.push(n);
                } else {
                    break;
                }
            }
            if l.is_empty() {
                break;
            }
            v.push(Message::Hosts(l));
        }
        // What the RIB knows comes before it says that the first setup is in effect.
        if v.len() < 8 && self.applied > self.first && !std::mem::replace(&mut s.told, true) {
            v.push(Message::Complete);
        }
        for v6 in [false, true] {
            let f = &mut self.pim[v6 as usize];
            while v.len() < 16 && !f.pending.is_empty() {
                let mut l = vec![];
                while l.len() < BATCH {
                    let Some(k) = f.pending.pop_first() else { break };
                    let e = f.ours.get(&k).copied();
                    l.push((k, e));
                }
                self.stats.entries_sent += l.len() as u64;
                v.push(Message::Entries(v6, l));
            }
            // While it is not certain whether PIM is just being restarted, nothing is said.
            let up = if f.complete { Some(true) } else if f.here || f.gone_at.is_some() { None } else { Some(false) };
            if f.pending.is_empty() && up.is_some() && f.told != up {
                f.told = up;
                v.push(Message::Pim(v6, up == Some(true)));
            }
        }
        v
    }

    pub fn tick(&mut self, now: Instant) {
        let hold = self.hold_time();
        let interval = self.conf.pair.as_ref().map_or(hold, |p| p.keepalive);
        if let Some(s) = &mut self.session {
            if now >= s.heard + hold {
                self.out.push(Out::Close("nothing was heard for the hold time".into()));
            } else if now >= s.sent + interval {
                s.sent = now;
                self.out.push(Out::Send(Message::Alive));
            }
        }
        if self.neighbors.first_key_value().is_some() && self.neighbors.len() > 1024 {
            self.neighbors.retain(|_, n| now < n.0 + NEIGHBOR_AGE);
        }
        if self.refused.as_ref().is_some_and(|r| now >= r.0 + 3 * hold) {
            self.refused = None;
        }
        self.settle(now);
    }

    pub fn deadline(&self, now: Instant) -> Option<Instant> {
        let p = self.pair()?;
        self.ports.as_ref()?;
        let s = self.session.as_ref().map(|s| (s.sent + p.keepalive).min(s.heard + self.hold_time()));
        let pim = self.pim.iter().filter_map(|f| f.gone_at).map(|t| t + PIM_GRACE);
        let delay = self.delay_end().filter(|t| !self.serving && *t > now);
        let refused = self.refused.as_ref().map(|r| r.0 + 3 * self.hold_time());
        s.into_iter().chain(self.judge(now).1).chain(pim).chain(delay).chain(refused).min()
    }

    /// The end of this process. `back`: another one follows, or the kernel goes on without.
    pub fn stop(&mut self, back: bool, now: Instant) {
        self.out.clear();
        if back || self.pair().is_none() {
            if self.session.is_some() {
                self.out.push(Out::Send(Message::Bye(Leaving::Back)));
            }
            return;
        }
        // Without routes this router is of no use to hosts if there is another one.
        if let (Verdict::Together, Some(mut s)) = (self.judge(now).0, self.setup.clone().filter(|s| !s.ask)) {
            s.generation += 1;
            s.bonds.iter_mut().for_each(|b| b.hold = true);
            self.out.push(Out::Setup(Some(s)));
        }
        if self.session.is_some() {
            self.out.push(Out::Send(Message::Bye(Leaving::Down)));
        }
    }

    /// `clear mlag role`: elect anew, by priority alone.
    pub fn reelect(&mut self) {
        self.set_role(Role::None);
        if self.session.is_some() {
            self.out.push(Out::Send(Message::Bye(Leaving::Elect)));
            self.out.push(Out::Close("roles are elected anew".into()));
        }
    }

}

pub fn ranges(v: &[(u16, u16)]) -> String {
    if v.is_empty() {
        return "none".into();
    }
    v.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(",")
}
