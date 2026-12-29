//! For an upgrade: everything that another process needs to go on where this one stops, see
//! `module_api::handover`.
//!
//! Large tables are written in columns, all else with the names of its fields. Neighbours,
//! instances, destinations and sets of attributes keep their numbers. What follows from the
//! rest is not written but found out again: indices, counters, and what the configuration
//! says, which the other process has.

use super::*;
use crate::columns::Column;
use crate::rpki::ServerState;
use crate::wire::open::Open;
use std::collections::VecDeque;
use std::os::fd::{AsFd, OwnedFd};
pub(super) use module_api::handover::{maybe_time, time, In, Out as Writer, Record};

/// What a route or a message looks like depends on more than the configuration. To be
/// raised with a change of the program that lets neighbours or the RIB get something else for
/// the same routes: everything is then worked out again after an upgrade.
const RULES: u32 = 3;
/// Rows of a table in one record.
const PART: usize = 1 << 16;
/// How long to wait for the RIB, and for the sessions to stop.
const PATIENCE: Duration = Duration::from_secs(10);
/// For connections on which nothing but a KEEPALIVE is missing.
const ALMOST: Duration = Duration::from_secs(1);

pub(super) type Fail = Box<dyn std::error::Error + Send + Sync>;
/// With its VRF.
type Listener = (Option<String>, OwnedFd);

/// What sessions and listeners do for a hand-over. Whoever has done it drops its sender.
#[derive(Clone)]
pub enum Step {
    /// Set up no more connections.
    Calm(Sender<()>),
    /// Read nothing more. Write nothing but KEEPALIVEs, and only between messages.
    Park(Sender<()>),
    /// Those that are parked, and the listening sockets.
    Tell(Sender<std::io::Result<Told>>),
    /// Go on.
    Resume,
    /// Another process goes on: end, but let nobody notice.
    Release(Sender<()>),
}

pub enum Told {
    Session(Box<Resting>),
    /// A listening socket for this VRF.
    Listener(Option<String>, OwnedFd),
}

/// A session where nothing happens.
pub struct Resting {
    pub peer: PeerId,
    pub epoch: u32,
    pub fd: OwnedFd,
    /// The beginning of a message.
    pub read: Vec<u8>,
    /// How often the round trip time was too long.
    pub slow: u32,
    /// What is still to be sent, and how much of the first one has been.
    pub queue: Vec<Out>,
    pub at: usize,
    /// If that is in the middle of a message, the rest is still written as soon as that is
    /// possible, and KEEPALIVEs behind it. From here comes how much of it, as numbers of 32 bits.
    pub more: Option<OwnedFd>,
}

/// A session of an earlier process that goes on.
pub struct Live {
    pub peer: PeerId,
    pub epoch: u32,
    pub conf: PeerConf,
    pub sess: SessionConf,
    pub stats: Arc<Stats>,
    pub neg: Negotiated,
    pub fd: OwnedFd,
    pub read: Vec<u8>,
    pub slow: u32,
    pub at: usize,
    pub more: Option<OwnedFd>,
    pub out: tokio::sync::mpsc::UnboundedReceiver<Out>,
    pub queued: Arc<AtomicUsize>,
    pub families: Arc<std::sync::Mutex<Vec<Family>>>,
}

/// The configuration of an instance that has been removed, or is not known yet.
pub(super) fn nobody() -> Instance {
    crate::config::implied_instance(0, String::new())
}

// ---- records -----------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct Main {
    #[serde(with = "time")]
    start: Instant,
    rules: u32,
    #[serde(default)]
    kept_forwarding: bool,
    ifaces: Vec<rib_api::InterfaceInfo>,
    vrfs: Vec<rib_api::VrfInfo>,
    #[serde(default)]
    routers: BTreeMap<u32, Ipv6Addr>,
    #[serde(default)]
    advertise: BTreeSet<u32>,
    #[serde(default)]
    flows_dirty: bool,
    /// Highest number of a neighbour so far, and one.
    #[serde(default)]
    peers: usize,
    /// Update groups that follow.
    groups: usize,
    /// Neighbour, path id, and the one that we use for it.
    #[serde(default)]
    tx_ids: Vec<(PeerId, u32, u32)>,
    /// `debug bgp` as entered.
    #[serde(default)]
    debug: BTreeSet<String>,
}

#[derive(Serialize)]
struct InstOut<'a> {
    vrf: &'a Option<String>,
    state: &'a Inst,
}

#[derive(Deserialize)]
struct InstIn {
    vrf: Option<String>,
    state: Inst,
}

/// Next hops for the RIB: number, attributes and table.
#[derive(Serialize, Deserialize)]
struct Set(u32, RouteAttrs, u32);

#[derive(Serialize, Deserialize)]
struct TabState {
    inst: usize,
    fam: Family,
    version: u64,
    dirty: Column,
    reap: Column,
    #[serde(default)]
    damp: Vec<(DestId, PeerId, u32, Flap)>,
    /// Of leaked paths: destination, path id, and the attributes and the neighbour there.
    #[serde(default)]
    origin: Vec<(DestId, u32, AttrId, PeerId)>,
    #[serde(default)]
    aggs: Vec<local::AggState>,
    #[serde(default)]
    labels: Option<labels::PerPrefix>,
}

/// An update group of the last table. What was sent to it follows.
#[derive(Serialize, Deserialize)]
struct GroupOf {
    inst: usize,
    fam: Family,
    state: export::GroupState,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct StatsState {
    rx: Vec<u64>,
    tx: Vec<u64>,
    last_rx: u32,
    last_tx: u32,
    last_update: u32,
    state: u32,
    rtt: u32,
    rejects: Vec<u32>,
}

/// Number, permit, prefix, and the lengths from and to.
type OrfEntry = (u32, bool, Prefix, u8, u8);
type Orf = [Option<crate::policy::PrefixList>; NFAM];

fn orf_entries(of: &Orf) -> Vec<(Family, Vec<OrfEntry>)> {
    let rules = |l: &crate::policy::PrefixList| l.rules().iter().map(|(n, r)| (*n, r.permit, r.prefix, r.ge, r.le)).collect();
    FAMILIES.into_iter().filter_map(|f| Some((f, rules(of[f as usize].as_ref()?)))).collect()
}

#[derive(Serialize, Deserialize)]
struct PeerState {
    id: PeerId,
    inst: usize,
    /// As configured, or as it was when it connected.
    conf: IpAddr,
    /// It was not configured, but belongs to this group.
    #[serde(default)]
    dynamic: Option<String>,
    addr: Option<IpAddr>,
    #[serde(default)]
    iface: Option<String>,
    #[serde(default)]
    reach: Option<u32>,
    kind: PeerKind,
    /// What it was when its session was started.
    #[serde(default)]
    given: Option<PeerKind>,
    epoch: u32,
    remote_as: u32,
    remote_id: [u8; 4],
    /// Families with End-of-RIB, and those in which routes were refused and not kept.
    #[serde(default)]
    eor: Vec<Family>,
    #[serde(default)]
    refused: Vec<Family>,
    #[serde(default)]
    stats: StatsState,
    #[serde(default)]
    last_reset: Option<String>,
    #[serde(default, with = "maybe_time")]
    reset_at: Option<Instant>,
    #[serde(default)]
    last_notify: Option<(bool, Notification)>,
    #[serde(default)]
    ups: u32,
    #[serde(default)]
    flaps: u32,
    #[serde(default, with = "maybe_time")]
    gr_until: Option<Instant>,
    /// Since the start of the system.
    #[serde(default)]
    llgr: Vec<(Family, Duration)>,
    #[serde(default)]
    gr_cap: Vec<Family>,
    #[serde(default)]
    llgr_cap: Vec<(Family, bool, u32)>,
    /// Too many prefixes: down until then, or for good.
    #[serde(default)]
    held: bool,
    #[serde(default, with = "maybe_time")]
    held_until: Option<Instant>,
    #[serde(default)]
    orf: Vec<(Family, Vec<OrfEntry>)>,
    #[serde(default)]
    orf_wait: Vec<Family>,
    /// What has arrived of a filter that is not complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    orf_next: Vec<(Family, Vec<OrfEntry>)>,
    #[serde(default)]
    warned: bool,
    /// The families that this is about, since 10.7.1-4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warned_for: Vec<Family>,
    #[serde(default)]
    errors: u64,
    #[serde(default)]
    bfd: Option<(bfd_api::SessionKey, bool)>,
    /// With `more` of [`Resting`], if there is one, and the connection.
    session: Option<SessionState>,
}

#[derive(Serialize, Deserialize)]
struct SessionState {
    neg: Negotiated,
    /// The OPEN messages: ours and theirs.
    opens: (Column, Column),
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    #[serde(with = "time")]
    since: Instant,
    ifindex: u32,
    /// Those to accept routes for: more than were agreed while capabilities change.
    families: Vec<Family>,
    read: Column,
    #[serde(default)]
    slow: u32,
    queue: Vec<Queued>,
    at: usize,
}

/// To be sent: messages of their own, or some that others get as well.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Queued {
    own: Column,
    /// The number of a [`Pack`], and our next hop.
    pack: Option<u32>,
    patch: Column,
    /// Void when the rules for this family change.
    family: Option<Family>,
}

#[derive(Serialize, Deserialize)]
struct Pack {
    data: Column,
    nh_offsets: Column,
    messages: u32,
}

#[derive(Serialize, Deserialize)]
struct RpkiState {
    vrf: Option<String>,
    /// 0: stopped by command.
    run: u32,
    servers: Vec<ServerState>,
}

impl StatsState {
    fn of(s: &Stats) -> StatsState {
        let all = |x: &[AtomicU64]| x.iter().map(|x| x.load(Relaxed)).collect();
        StatsState {
            rx: all(&s.rx),
            tx: all(&s.tx),
            last_rx: s.last_rx.load(Relaxed),
            last_tx: s.last_tx.load(Relaxed),
            last_update: s.last_update.load(Relaxed),
            state: s.state.load(Relaxed),
            rtt: s.rtt.load(Relaxed),
            rejects: s.rejects.iter().map(|x| x.load(Relaxed)).collect(),
        }
    }
    fn into_stats(self) -> Stats {
        let s = Stats { last_rx: self.last_rx.into(), last_tx: self.last_tx.into(), last_update: self.last_update.into(), state: self.state.into(), rtt: self.rtt.into(), ..Default::default() };
        for (to, from) in s.rx.iter().zip(self.rx).chain(s.tx.iter().zip(self.tx)) {
            to.store(from, Relaxed);
        }
        s.rejects.iter().zip(self.rejects).for_each(|(to, from)| to.store(from, Relaxed));
        s
    }
}

// ---- the old process ---------------------------------------------------

impl Engine {
    /// Stop, write everything and wait for what comes of it. Returns false if another process
    /// goes on.
    pub(super) fn hand_over(&mut self, mut to: Writer, reply: Sender<Result<(), String>>) -> bool {
        let mut later = VecDeque::new();
        // Most of these stay as they are, so the sessions go on meanwhile.
        self.store.follow(false);
        let r = self.export_attributes(&mut to).map_err(|e| e.to_string());
        self.store.follow(true);
        let r = r.and_then(|()| self.freeze(&mut later)).and_then(|(rest, listeners)| {
            let r = self.export(&mut to, rest, listeners);
            r.and_then(|()| Ok(to.flush()?)).map_err(|e| e.to_string())
        });
        self.store.follow(false);
        let mut wait = r.is_ok();
        drop(to);
        let _ = reply.send(r);
        while wait {
            match self.rx.recv() {
                Ok(Event::Release { done }) => {
                    self.ask(Step::Release, PATIENCE, &mut Some(&mut later));
                    (self.rib, self.fib_tx, self.bfd) = (None, None, None);
                    drop(done);
                    return false;
                }
                Ok(Event::Resume) | Err(_) => wait = false,
                Ok(e @ Event::Stop { .. }) => {
                    later.push_back(e);
                    wait = false;
                }
                Ok(e) => later.push_back(e),
            }
        }
        let _ = self.ctl.send(Ctl::Rest(Step::Resume));
        for e in later {
            self.handle(e);
        }
        true
    }

    /// Get to a point where everything that has happened is in our tables, and where all that
    /// follows from it is done or in a queue. What happens then goes to `later`.
    fn freeze(&mut self, later: &mut VecDeque<Event>) -> Result<(Vec<Resting>, Vec<Listener>), String> {
        // The most of it while the sessions go on.
        let rx = self.rx.clone();
        rx.try_iter().take(rx.len()).for_each(|e| self.handle(e));
        self.barrier(None)?;
        self.ask(Step::Calm, ALMOST, &mut None);
        if !self.ask(Step::Park, PATIENCE, &mut None) {
            return Err("a session of BGP does not come to rest".into());
        }
        self.drain();
        self.barrier(None)?;
        self.barrier(Some(later))?;
        let (tx, rx) = crossbeam_channel::unbounded();
        let _ = self.ctl.send(Ctl::Rest(Step::Tell(tx)));
        let (mut rest, mut listeners) = (vec![], vec![]);
        let until = Instant::now() + PATIENCE;
        loop {
            match rx.recv_deadline(until) {
                Ok(Ok(Told::Session(s))) => rest.push(*s),
                Ok(Ok(Told::Listener(vrf, fd))) => listeners.push((vrf, fd)),
                Ok(Err(e)) => return Err(e.to_string()),
                Err(RecvTimeoutError::Disconnected) => return Ok((rest, listeners)),
                Err(RecvTimeoutError::Timeout) => return Err("a session of BGP does not answer".into()),
            }
        }
    }

    /// Send a request to all sessions. Returns whether all have done it in time.
    fn ask(&mut self, step: impl Fn(Sender<()>) -> Step, limit: Duration, later: &mut Option<&mut VecDeque<Event>>) -> bool {
        let (tx, rx) = crossbeam_channel::bounded(0);
        let _ = self.ctl.send(Ctl::Rest(step(tx)));
        self.wait(Instant::now() + limit, later, |_| matches!(rx.try_recv(), Err(crossbeam_channel::TryRecvError::Disconnected)))
    }

    /// Handle events until `done`, or put them aside.
    fn wait(&mut self, until: Instant, later: &mut Option<&mut VecDeque<Event>>, done: impl Fn(&Engine) -> bool) -> bool {
        while !done(self) {
            if Instant::now() >= until {
                return false;
            }
            match (self.rx.recv_timeout(Duration::from_millis(1)), &mut *later) {
                // Answers to us.
                (Ok(e @ Event::Rib(RibEvent::Synced(_) | RibEvent::Labels { .. })), _) | (Ok(e), None) => self.handle(e),
                (Ok(e), Some(l)) => l.push_back(e),
                (Err(_), _) => {}
            }
        }
        true
    }

    /// Finish what there is to do, and wait until the RIB has done all of it.
    fn barrier(&mut self, mut later: Option<&mut VecDeque<Event>>) -> Result<(), String> {
        self.settle(true);
        let (Some(r), Some(fib)) = (self.rib.clone(), &self.fib_tx) else { return Ok(()) };
        const GONE: &str = "the RIB does not answer";
        let until = Instant::now() + PATIENCE;
        let (tx, rx) = crossbeam_channel::bounded(1);
        fib.send(rejoin::Fib::Reached(tx)).map_err(|_| GONE)?;
        if !self.wait(until, &mut later, |_| rx.try_recv().is_ok()) {
            return Err(GONE.into());
        }
        let n = self.synced + 1;
        r.sync(n).map_err(|_| GONE)?;
        if !self.wait(until, &mut later, |e| e.synced >= n) {
            return Err(GONE.into());
        }
        Ok(())
    }

    /// Write everything. `rest`: the sessions; there must be one for each neighbour that is up.
    pub(super) fn export(&self, to: &mut Writer, rest: Vec<Resting>, listeners: Vec<Listener>) -> Result<(), Fail> {
        let tx_ids = self.tx_ids.all();
        let mut vrfs: Vec<_> = self.vrfs.values().cloned().collect();
        vrfs.sort_by_key(|v| v.id.0);
        to.put("bgp", &Main {
            start: self.start,
            rules: RULES,
            kept_forwarding: self.kept_forwarding,
            ifaces: self.ifaces.values().cloned().collect(),
            vrfs,
            routers: self.routers.clone(),
            advertise: self.advertise.clone(),
            flows_dirty: self.flows_dirty,
            peers: self.peers.len(),
            groups: self.insts.iter().flat_map(|i| i.tabs.iter().flatten()).map(|t| t.groups.len()).sum(),
            tx_ids,
            debug: debug::typed(),
        })?;
        to.put("gate", &self.gate)?;
        to.put("left", &self.left)?;
        to.put("rejoin", &self.rejoin)?;
        to.put("labels", &self.labels)?;
        to.put("vpn", &self.vpn)?;
        to.put("srv6", &self.srv6)?;
        to.put("evpn", &self.evpn)?;
        to.put("ls", &self.ls)?;
        let insts: Vec<_> = self.insts.iter().map(|i| InstOut { vrf: &i.conf.vrf, state: i }).collect();
        to.put("instances", &insts)?;
        let hops: Vec<_> = self.nhs.list.iter().enumerate().filter(|n| n.1.refs > 0).collect();
        to.put("next hops", &hops)?;
        let mut sets = self.fibs.list.iter().enumerate().filter_map(|(i, s)| s.0.clone().map(|(a, t)| Set(i as u32, a, t))).peekable();
        while sets.peek().is_some() {
            to.put("installed", &sets.by_ref().take(PART).collect::<Vec<_>>())?;
        }
        self.export_attributes(to)?;
        let tables = || self.insts.iter().enumerate().flat_map(|(i, x)| FAMILIES.into_iter().zip(&x.tabs).filter_map(move |(f, t)| Some((i, f, t.as_deref()?))));
        for (inst, fam, t) in tables() {
            let mut damp: Vec<_> = t.damp.iter().map(|((d, p, i), f)| (*d, *p, *i, *f)).collect();
            damp.sort_unstable_by_key(|x| (x.0, x.1, x.2));
            let mut origin: Vec<_> = t.origin.iter().map(|((d, i), (a, p))| (*d, *i, *a, *p)).collect();
            origin.sort_unstable();
            let s = TabState {
                inst,
                fam,
                version: t.version,
                dirty: t.dirty.iter().copied().collect(),
                reap: t.reap.iter().copied().collect(),
                damp,
                origin,
                aggs: t.aggs.iter().map(|a| a.state()).collect(),
                labels: t.labels.clone(),
            };
            to.put("table", &s)?;
            for r in t.t.export(PART) {
                to.put("routes", &r)?;
            }
        }
        self.export_peers(to, rest)?;
        for (inst, fam, t) in tables() {
            for g in &t.groups {
                to.put("group", &GroupOf { inst, fam, state: g.state(self.group_is_current(g)) })?;
                for s in g.sent(PART) {
                    to.put("sent", &s)?;
                }
            }
        }
        let mut rpki: Vec<_> = self.rpki.iter().collect();
        rpki.sort_by_key(|r| r.0);
        for (vrf, r) in rpki {
            to.put("rpki", &RpkiState { vrf: vrf.clone(), run: r.run, servers: r.vrps.export() })?;
        }
        self.dumps_export(to)?;
        for (vrf, fd) in listeners {
            to.put_with("listener", &vrf, &[fd.as_fd()])?;
        }
        Ok(())
    }

    pub(super) fn export_attributes(&self, to: &mut Writer) -> Result<(), Fail> {
        for s in self.store.export(PART) {
            to.put("attributes", &s)?;
        }
        Ok(())
    }

    fn export_peers(&self, to: &mut Writer, rest: Vec<Resting>) -> Result<(), Fail> {
        let mut rest: HashMap<(PeerId, u32), Resting> = rest.into_iter().map(|r| ((r.peer, r.epoch), r)).collect();
        // Neighbours of one group have the same messages in their queues.
        let mut packs: HashMap<*const Packed, u32> = HashMap::new();
        for p in self.live_peers() {
            let mut fds = vec![];
            let mut session = None;
            if let Some(s) = &p.sess {
                let r = rest.remove(&(p.id, p.epoch)).ok_or_else(|| format!("the session with {} is ending", p.name()))?;
                let mut queue = vec![];
                for o in r.queue.iter().enumerate().filter(|(i, o)| !o.is_void() || *i == 0 && r.at > 0).map(|x| x.1) {
                    queue.push(match o {
                        Out::Own(v) => Queued { own: Column(v.clone()), ..Default::default() },
                        Out::Shared(m, patch, stop) => {
                            let next = packs.len() as u32;
                            let n = *packs.entry(Arc::as_ptr(m)).or_insert(next);
                            if n == next {
                                to.put("messages", &Pack { data: Column(m.data.clone()), nh_offsets: m.nh_offsets.iter().copied().collect(), messages: m.messages })?;
                            }
                            let family = stop.as_ref().and_then(|x| self.family_of(p, x));
                            Queued { pack: Some(n), patch: Column(patch.to_vec()), family, ..Default::default() }
                        }
                        Out::Close(_) => return Err(format!("the session with {} is ending", p.name()).into()),
                    });
                }
                let sock = |a: SocketAddr| (scope::from_socket(a), a.port());
                session = Some(SessionState {
                    neg: s.neg.clone(),
                    opens: (Column(s.neg.opens.0.clone()), Column(s.neg.opens.1.clone())),
                    local: sock(s.local),
                    remote: sock(s.remote),
                    since: s.since,
                    ifindex: s.ifindex,
                    families: s.out.families.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                    read: Column(r.read),
                    slow: r.slow,
                    queue,
                    at: r.at,
                });
                fds.extend(r.more);
                fds.push(r.fd);
            }
            let fams = |f: fn(&AfCount) -> bool| FAMILIES.into_iter().filter(|x| f(&p.count[*x as usize])).collect();
            let s = PeerState {
                id: p.id,
                inst: p.inst,
                conf: p.conf.addr,
                dynamic: p.conf.group.clone().filter(|_| p.conf.dynamic),
                addr: p.addr,
                iface: p.iface.as_deref().map(String::from),
                reach: p.reach,
                kind: p.kind,
                given: p.given.as_ref().map(|g| given_kind(&g.1)),
                epoch: p.epoch,
                remote_as: p.remote_as,
                remote_id: p.remote_id,
                eor: fams(|c| c.eor),
                refused: fams(|c| c.refused),
                stats: StatsState::of(&p.stats),
                last_reset: p.last_reset.clone(),
                reset_at: p.reset_at,
                last_notify: p.last_notify.clone(),
                ups: p.ups,
                flaps: p.flaps,
                gr_until: p.gr_until,
                llgr: FAMILIES.into_iter().filter_map(|f| Some((f, time::to_duration(p.llgr[f as usize]?)))).collect(),
                gr_cap: p.gr_cap.clone(),
                llgr_cap: p.llgr_cap.clone(),
                held: p.held.is_some(),
                held_until: p.held.flatten(),
                orf: orf_entries(&p.orf),
                orf_wait: p.orf_wait.clone(),
                orf_next: orf_entries(&p.orf_next),
                warned: p.warned.contains(&true),
                warned_for: FAMILIES.into_iter().filter(|f| p.warned[*f as usize]).collect(),
                errors: p.errors,
                bfd: p.bfd,
                session,
            };
            to.put_with("neighbor", &s, &fds.iter().map(|f| f.as_fd()).collect::<Vec<_>>())?;
        }
        Ok(())
    }

    /// The family in which a neighbour's announcements are void with this switch.
    fn family_of(&self, p: &Peer, stop: &Arc<AtomicBool>) -> Option<Family> {
        let groups = self.insts[p.inst].tabs.iter().flatten().flat_map(|t| &t.groups);
        groups.filter(|g| g.members.iter().any(|m| m.id == p.id && Arc::ptr_eq(&m.stop, stop))).map(|g| g.p.fam).next()
    }
}

fn given_kind(s: &SessionConf) -> PeerKind {
    match (s.ebgp, s.confed) {
        (true, _) => PeerKind::Ebgp,
        (_, true) => PeerKind::Confed,
        _ => PeerKind::Ibgp,
    }
}

// ---- the new process ---------------------------------------------------

/// A session whose queue is not in order yet.
struct Pending {
    peer: PeerId,
    s: SessionState,
    fd: OwnedFd,
    more: Option<OwnedFd>,
    out: tokio::sync::mpsc::UnboundedReceiver<Out>,
}

impl Engine {
    /// Become what another process was. This one has the same configuration, and nothing has
    /// happened to it yet. Nobody but the RIB, and others that tell us things, hears of it: what
    /// goes to the sessions is for when they begin.
    pub(super) fn adopt(&mut self, conf: Config, from: &mut In) -> Result<(), String> {
        self.import(conf, from).map_err(|e| e.to_string())
    }

    fn import(&mut self, conf: Config, from: &mut In) -> Result<(), Fail> {
        // The sets of attributes are most of the work, and nobody looks at them before the end.
        let (sets, rx) = crossbeam_channel::unbounded::<Record>();
        let mut store = std::mem::take(&mut self.store);
        let store = std::thread::Builder::new().name("bgp-attributes".into()).spawn(move || {
            rx.iter().try_for_each(|r| Ok::<_, Fail>(store.restore(r.get()?)?))?;
            store.restored()?;
            Ok::<_, Fail>(store)
        })?;
        let mut conf = Some(conf);
        let mut rules = RULES;
        let mut left = 0;
        let mut packs: Vec<Arc<Packed>> = vec![];
        let mut pending: Vec<Pending> = vec![];
        let mut listeners = vec![];
        // The parts of the last group, and where it belongs.
        let mut groups: Vec<Group> = vec![];
        let mut at = (0, Family::V4Unicast);
        let mut rpki = vec![];
        while let Some(mut r) = from.next()? {
            if !matches!(r.kind(), "sent") && !groups.is_empty() {
                self.known_tab(at)?.groups.append(&mut groups);
            }
            match r.kind() {
                "bgp" => {
                    let m: Main = r.get()?;
                    (rules, left) = (m.rules, m.groups);
                    self.peers.resize_with(m.peers.clamp(1, PeerId::MAX as usize), || None);
                    self.start = m.start;
                    self.kept_forwarding = m.kept_forwarding;
                    self.ifaces = m.ifaces.into_iter().map(|i| (i.ifindex, i)).collect();
                    self.vrfs = m.vrfs.into_iter().map(|v| (v.name.clone(), v)).collect();
                    (self.routers, self.advertise, self.flows_dirty) = (m.routers, m.advertise, m.flows_dirty);
                    self.tx_ids.restore(m.tx_ids);
                    debug::restore(m.debug);
                }
                "gate" => self.gate = r.get()?,
                "left" => self.left = r.get()?,
                "rejoin" => self.rejoin = r.get()?,
                "labels" => self.labels = r.get()?,
                "vpn" => self.vpn = r.get()?,
                "srv6" => self.srv6 = r.get()?,
                "evpn" => self.evpn = r.get()?,
                "ls" => self.ls_adopt(r.get()?),
                "instances" => {
                    // Depends on what the RIB has told.
                    self.take_conf(conf.take().ok_or("instances come twice")?);
                    self.adopt_instances(r.get()?)?;
                }
                "next hops" => self.adopt_nexthops(r.get()?)?,
                "installed" => {
                    for Set(i, a, t) in r.get::<Vec<Set>>()? {
                        self.fibs.restore(i, (a, t))?;
                    }
                }
                // If that has failed, it says so in the end.
                "attributes" => drop(sets.send(r)),
                "table" => {
                    let t: TabState = r.get()?;
                    at = (t.inst, t.fam);
                    self.adopt_table(t)?;
                }
                "routes" => self.known_tab(at)?.t.restore(r.get()?)?,
                "messages" => {
                    let p: Pack = r.get()?;
                    packs.push(Arc::new(Packed { data: p.data.0, nh_offsets: p.nh_offsets.u32s().collect(), messages: p.messages }));
                }
                "neighbor" => {
                    let fds = std::mem::take(&mut r.fds);
                    pending.extend(self.adopt_peer(r.get()?, fds)?);
                }
                "group" => {
                    let g: GroupOf = r.get()?;
                    left = left.checked_sub(1).ok_or("a group too many")?;
                    at = (g.inst, g.fam);
                    groups = self.restore_group(&g.state)?;
                }
                "sent" => {
                    let s: export::Sent = r.get()?;
                    groups.iter_mut().for_each(|g| g.restore_sent(&s));
                }
                "rpki" => rpki.push(r.get::<RpkiState>()?),
                "dump" => self.dump_adopt(r)?,
                "listener" => {
                    let fd = r.fd()?;
                    listeners.push((r.get::<Option<String>>()?, fd));
                }
                _ => r.unknown()?,
            }
        }
        if !groups.is_empty() {
            self.known_tab(at)?.groups.append(&mut groups);
        }
        if conf.is_some() || left > 0 {
            return Err("the tables of BGP are missing".into());
        }
        drop(sets);
        self.insts.iter_mut().flat_map(|x| x.tabs.iter_mut().flatten()).for_each(|t| t.t.restored());
        self.store = store.join().map_err(|_| "a panic")??;
        self.count_again()?;
        let live = pending.into_iter().map(|p| self.session_adopted(p, &packs)).collect::<Result<Vec<_>, _>>()?;
        // From here on nothing can fail.
        self.sessions_adopted(live, listeners);
        for r in rpki {
            self.rpki_adopt(r);
        }
        self.rib_again();
        // Before the old process leaves, so that BFD never ends them.
        for (id, key) in self.live_peers().filter_map(|p| Some((p.id, p.bfd?.0))).collect::<Vec<_>>() {
            self.bfd_again(id, key);
        }
        self.monitor_configure();
        self.evpn_adopted();
        self.ls_adopted();
        if rules != RULES {
            self.work_out_again();
        }
        self.mark();
        Ok(())
    }

    /// Before `adopt`: hear what the RIB would not tell again.
    pub fn listen_to_rib(&self) {
        if let Some(r) = &self.rib {
            let _ = r.subscribe(rib_api::Subscription { fib_results: true, ..Default::default() });
        }
    }

    /// Wait for another process, to go on in its place. Returns what has happened meanwhile, or
    /// `None` if that will not be.
    pub fn succeed(&mut self) -> Option<VecDeque<Event>> {
        let mut later = VecDeque::new();
        loop {
            match self.rx.recv().ok()? {
                Event::Adopt { conf, mut from, reply } => {
                    let conf = conf.map_or_else(|| self.tree.compile().map(|c| c.0), |c| Ok(*c));
                    let r = conf.and_then(|c| self.adopt(c, &mut from));
                    let _ = reply.send((from, r));
                }
                // Those of the old process must be ours before it leaves.
                Event::BfdService(c) => self.bfd_service(c),
                Event::Go => return Some(later),
                Event::Stop { .. } => return None,
                e => later.push_back(e),
            }
        }
    }

    /// The process before this one has released everything. `later` has what happened since it
    /// began to write.
    pub fn go(&mut self, later: VecDeque<Event>) {
        for e in later {
            self.handle(e);
        }
        // Those whose session was not up yet. Others wait for something that starts them.
        for p in self.live_peers().filter(|p| p.sess.is_none()) {
            if let Some((conf, sess)) = p.given.as_deref().cloned() {
                let _ = self.ctl.send(Ctl::Start { peer: p.id, conf: Box::new(conf), sess: Box::new(sess), stats: p.stats.clone() });
            }
        }
    }

    fn known_tab(&mut self, (i, f): (usize, Family)) -> Result<&mut Tab, Fail> {
        Ok(self.insts.get_mut(i).and_then(|x| x.tabs[f as usize].as_mut()).ok_or("a table is missing")?)
    }

    fn adopt_instances(&mut self, all: Vec<InstIn>) -> Result<(), Fail> {
        for InstIn { vrf, state } in all {
            let c = self.conf.instances.iter().find(|c| c.vrf == vrf).cloned();
            // One that has been removed keeps its number.
            let conf = c.unwrap_or_else(|| Instance { vrf, ..nobody() });
            self.insts.push(Inst { conf, ..state });
        }
        match self.conf.instances.iter().find(|c| !self.insts.iter().any(|i| i.conf.vrf == c.vrf)) {
            Some(c) => Err(format!("the instance {} is missing", c.vrf.as_deref().unwrap_or("default")).into()),
            None => Ok(()),
        }
    }

    fn adopt_nexthops(&mut self, all: Vec<(u32, Nh)>) -> Result<(), Fail> {
        for (i, n) in all {
            if n.inst as usize >= self.insts.len() || (i as usize) < self.nhs.list.len() {
                return Err("a next hop that cannot be".into());
            }
            while self.nhs.list.len() < i as usize {
                self.nhs.free.push(self.nhs.list.len() as u32);
                self.nhs.list.push(Nh { gates: vec![], ..n.clone() });
            }
            self.nhs.map.insert((n.inst, n.addr, n.color), i);
            self.nhs.list.push(n);
        }
        Ok(())
    }

    fn adopt_table(&mut self, s: TabState) -> Result<(), Fail> {
        if s.inst >= self.insts.len() || s.fam != s.fam.table() || self.insts[s.inst].tabs[s.fam as usize].is_some() {
            return Err("a table that cannot be".into());
        }
        let t = self.tab(s.inst, s.fam);
        t.version = s.version;
        t.dirty = s.dirty.u32s().collect();
        t.reap = s.reap.u32s().collect();
        t.damp = s.damp.into_iter().map(|(d, p, i, f)| ((d, p, i), f)).collect();
        t.origin = s.origin.into_iter().map(|(d, i, a, p)| ((d, i), (a, p))).collect();
        t.labels = s.labels;
        for a in &s.aggs {
            t.aggs.iter_mut().filter(|x| x.conf.prefix == a.prefix).for_each(|x| x.restore(a));
        }
        Ok(())
    }

    fn adopt_peer(&mut self, s: PeerState, mut fds: Vec<OwnedFd>) -> Result<Option<Pending>, Fail> {
        let n = &self.insts.get(s.inst).ok_or("a neighbour without an instance")?.conf;
        let conf = match &s.dynamic {
            Some(g) => n.groups.get(g).map(|t| from_group(t, g, s.conf)),
            None => n.peers.get(&s.conf).cloned(),
        };
        let conf = conf.ok_or_else(|| format!("the neighbour {} is not configured", scope::bare(s.conf)))?;
        if self.peers.len() <= s.id as usize {
            self.peers.resize_with(s.id as usize + 1, || None);
        }
        if s.id == LOCAL || self.peers[s.id as usize].is_some() || self.by_addr.insert((s.inst, conf.addr), s.id).is_some() {
            return Err("a neighbour comes twice".into());
        }
        let mut count = [AfCount::default(); NFAM];
        s.eor.iter().for_each(|f| count[*f as usize].eor = true);
        s.refused.iter().for_each(|f| count[*f as usize].refused = true);
        let filters = |of: Vec<(Family, Vec<OrfEntry>)>| {
            let mut orf: Orf = Default::default();
            for (f, rules) in of {
                let rule = |(n, permit, prefix, ge, le)| (n, crate::policy::PrefixRule { permit, prefix, ge, le, any: false, wild: None });
                orf[f as usize].get_or_insert_default().rules_mut().extend(rules.into_iter().map(rule));
            }
            orf
        };
        let old = s.warned && s.warned_for.is_empty();
        let mut warned = [old; NFAM];
        s.warned_for.iter().for_each(|f| warned[*f as usize] = true);
        let mut llgr = [None; NFAM];
        s.llgr.into_iter().for_each(|(f, t)| llgr[f as usize] = Some(time::from_duration(t)));
        let mut p = Peer {
            id: s.id,
            inst: s.inst,
            names: Self::names(&conf, s.addr),
            conf,
            given: None,
            addr: s.addr,
            iface: s.iface.map(|i| i.into()),
            reach: s.reach,
            kind: s.kind,
            epoch: s.epoch,
            sess: None,
            remote_as: s.remote_as,
            remote_id: s.remote_id,
            count,
            stats: Arc::new(s.stats.into_stats()),
            last_reset: s.last_reset,
            reset_at: s.reset_at,
            last_notify: s.last_notify,
            ups: s.ups,
            flaps: s.flaps,
            gr_until: s.gr_until,
            llgr,
            gr_cap: s.gr_cap,
            llgr_cap: s.llgr_cap,
            held: s.held.then_some(s.held_until),
            orf: filters(s.orf),
            orf_wait: s.orf_wait,
            orf_next: filters(s.orf_next),
            warned,
            errors: s.errors,
            bfd: s.bfd,
            idle: false,
        };
        let mut pending = None;
        match s.session {
            None => p.stats.state.store(0, Relaxed),
            Some(mut s) => {
                s.neg.opens = Arc::new((std::mem::take(&mut s.opens.0 .0), std::mem::take(&mut s.opens.1 .0)));
                Open::decode(&s.neg.opens.1).map_err(|e| format!("{}: {e}", p.name()))?;
                let (tx, out) = tokio::sync::mpsc::unbounded_channel();
                p.sess = Some(Session {
                    neg: s.neg.clone(),
                    local: scope::to_socket(s.local.0, s.local.1),
                    remote: scope::to_socket(s.remote.0, s.remote.1),
                    out: Outbox { tx, queued: Arc::default(), families: Arc::new(std::sync::Mutex::new(std::mem::take(&mut s.families))) },
                    since: s.since,
                    ifindex: s.ifindex,
                });
                pending = Some(Pending { peer: p.id, s, fd: fds.pop().ok_or("a session without a connection")?, more: fds.pop(), out });
            }
        }
        let id = p.id;
        self.peers[id as usize] = Some(p);
        if let Some(k) = s.given {
            let given = self.to_start(id, k);
            self.peer_mut(id).given = Some(Box::new(given));
        }
        Ok(pending)
    }

    /// Check all numbers, and count who uses what.
    fn count_again(&mut self) -> Result<(), Fail> {
        const ATTRIBUTES: &str = "attributes of a route are missing";
        let e = &self.evpn;
        let vrfs = e.vrf_rts.values().chain(e.at_vrf.values()).flatten();
        if e.inst.iter().chain(e.l3.keys()).chain(vrfs).chain(e.l2.values().filter_map(|l| l.tenant.as_ref())).any(|i| *i >= self.insts.len()) {
            return Err("an instance is missing".into());
        }
        let (store, peers, fibs) = (&self.store, &mut self.peers, &mut self.fibs);
        let attrs = |a: AttrId| store.find(a).map(|_| store.retain(a, 1)).ok_or(ATTRIBUTES);
        for x in &mut self.insts {
            for (f, t) in x.tabs.iter_mut().enumerate().filter_map(|(f, t)| Some((f, t.as_mut()?))) {
                let slots = t.t.slots() as u32;
                let known = |d: &DestId| *d < slots;
                for d in 0..slots {
                    fibs.count(t.t.dest(d).fib)?;
                    for p in t.t.paths(d) {
                        attrs(p.attr)?;
                        if p.peer != LOCAL {
                            let c = &mut peers.get_mut(p.peer as usize).and_then(|p| p.as_mut()).ok_or("a route of an unknown neighbour")?.count[f];
                            c.paths += 1;
                            c.filtered += (p.flags & P_FILTERED != 0) as u32;
                        }
                    }
                }
                t.origin.values().try_for_each(|o| attrs(o.0))?;
                for g in &t.groups {
                    g.held().try_for_each(attrs)?;
                }
                if !t.dirty.iter().chain(&t.reap).chain(t.origin.keys().map(|k| &k.0)).all(known) || t.groups.iter().any(|g| !g.fits(slots)) {
                    return Err("a destination is missing".into());
                }
            }
        }
        // Nobody would ever remove what nobody refers to.
        self.fibs.restored();
        self.store.sweep();
        let nhs = &mut self.nhs.list;
        let mut nexthop = |n: u32| nhs.get_mut(n as usize).map(|n| n.refs += 1).ok_or("a next hop is missing");
        for (_, e) in self.store.iter().filter(|e| e.1.nh != NO_NH) {
            nexthop(e.nh)?;
        }
        for p in self.peers.iter().flatten() {
            p.reach.map_or(Ok(()), &mut nexthop)?;
        }
        // The RIB does not follow them yet.
        let rib = self.rib.take();
        let free: HashSet<u32> = self.nhs.free.iter().copied().collect();
        for i in (0..self.nhs.list.len() as u32).filter(|i| !free.contains(i)) {
            self.nhs.list[i as usize].refs += 1;
            self.nh_release(i);
        }
        self.rib = rib;
        Ok(())
    }

    fn session_adopted(&mut self, p: Pending, packs: &[Arc<Packed>]) -> Result<Live, Fail> {
        let Pending { peer: id, s, fd, more, out } = p;
        let p = self.peer(id);
        let sess = p.sess.as_ref().ok_or("no session")?;
        let groups = || self.insts[p.inst].tabs.iter().flatten().flat_map(|t| &t.groups);
        for q in s.queue {
            sess.out.send(match q.pack {
                None => Out::Own(q.own.0),
                Some(n) => {
                    let member = |f| groups().filter(|g| g.p.fam == f).flat_map(|g| &g.members).find(|m| m.id == id);
                    let m = packs.get(n as usize).ok_or("messages are missing")?;
                    if m.nh_offsets.iter().any(|o| *o as usize + q.patch.0.len() > m.data.len()) {
                        return Err("messages without a place for the next hop".into());
                    }
                    Out::Shared(m.clone(), q.patch.0.into(), q.family.and_then(member).map(|m| m.stop.clone()))
                }
            });
        }
        let (conf, conf2) = p.given.as_deref().cloned().unwrap_or_else(|| self.to_start(id, p.kind));
        let (queued, families) = (sess.out.queued.clone(), sess.out.families.clone());
        Ok(Live { peer: id, epoch: p.epoch, conf, sess: conf2, stats: p.stats.clone(), neg: s.neg, fd, read: s.read.0, slow: s.slow, at: s.at, more, out, queued, families })
    }

    fn sessions_adopted(&mut self, live: Vec<Live>, listeners: Vec<Listener>) {
        let there: Vec<Option<String>> = listeners.iter().map(|l| l.0.clone()).collect();
        let default = there.contains(&None) && self.insts.iter().any(|x| x.conf.device().is_none() && x.vrf_ready);
        for l in &listeners {
            let _ = self.ctl.send(Ctl::Keys { vrf: l.0.clone(), keys: self.range_keys(&l.0) });
        }
        let _ = self.ctl.send(Ctl::Listeners { all: listeners, default });
        for l in live {
            let _ = self.ctl.send(Ctl::Adopt(Box::new(l)));
        }
        for i in 0..self.insts.len() {
            let x = &self.insts[i];
            if x.vrf_ready && !(if x.conf.device().is_none() { default } else { there.contains(&x.conf.vrf) }) {
                self.listen(i);
            }
        }
    }

    fn rpki_adopt(&mut self, s: RpkiState) {
        let Some(conf) = self.conf.rpki.iter().find(|r| r.vrf == s.vrf).cloned() else { return };
        self.rpki_run = self.rpki_run.max(s.run);
        let mut vrps = if s.run == 0 { Default::default() } else { crate::rpki::Vrps::new(&conf) };
        let before = vrps.restore(s.servers);
        if s.run != 0 {
            let _ = self.ctl.send(Ctl::Rpki { run: s.run, conf: conf.clone(), before });
        }
        self.rpki.insert(s.vrf, Rpki { vrps, conf, run: s.run });
    }

    /// The process before this one had other rules. Neighbours get what is different.
    fn work_out_again(&mut self) {
        for id in self.live_peers().filter(|p| p.sess.is_some()).map(|p| p.id).collect::<Vec<_>>() {
            for f in FAMILIES {
                if self.peers[id as usize].as_ref().is_some_and(|p| p.active(f)) {
                    self.soft_in(id, f);
                }
            }
        }
        for i in 0..self.insts.len() {
            self.redecide(i);
            self.insts[i].tabs.iter_mut().flatten().flat_map(|t| &mut t.groups).for_each(|g| g.mark_all());
        }
    }
}

// ---- forms -------------------------------------------------------------

/// Maps, sorted, as lists: the keys are not only strings.
pub(super) mod map {
    use super::*;
    use serde::{Deserializer, Serializer};
    use std::hash::Hash;

    pub fn serialize<K: Serialize + Ord, V: Serialize, S: Serializer>(m: &HashMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        let mut all: Vec<(&K, &V)> = m.iter().collect();
        all.sort_unstable_by(|a, b| a.0.cmp(b.0));
        all.serialize(s)
    }
    pub fn deserialize<'a, K: Deserialize<'a> + Eq + Hash, V: Deserialize<'a>, D: Deserializer<'a>>(d: D) -> Result<HashMap<K, V>, D::Error> {
        Ok(Vec::<(K, V)>::deserialize(d)?.into_iter().collect())
    }
}

pub(super) mod set {
    use super::*;
    use serde::{Deserializer, Serializer};
    use std::hash::Hash;

    pub fn serialize<T: Serialize + Ord, S: Serializer>(m: &HashSet<T>, s: S) -> Result<S::Ok, S::Error> {
        let mut all: Vec<&T> = m.iter().collect();
        all.sort_unstable();
        all.serialize(s)
    }
    pub fn deserialize<'a, T: Deserialize<'a> + Eq + Hash, D: Deserializer<'a>>(d: D) -> Result<HashSet<T>, D::Error> {
        Ok(Vec::<T>::deserialize(d)?.into_iter().collect())
    }
}

pub(super) mod two_sets {
    use super::*;
    use serde::{Deserializer, Serializer};

    type Sets = [HashSet<[u8; 8]>; 2];

    pub fn serialize<S: Serializer>(m: &Sets, s: S) -> Result<S::Ok, S::Error> {
        m.each_ref().map(|x| x.iter().collect::<BTreeSet<_>>()).serialize(s)
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Sets, D::Error> {
        Deserialize::deserialize(d)
    }
}

pub(super) mod queue {
    use super::*;
    use serde::{Deserializer, Serializer};

    type Queue = VecDeque<(Instant, Family, VrfId, Vec<Prefix>)>;

    pub fn serialize<S: Serializer>(q: &Queue, s: S) -> Result<S::Ok, S::Error> {
        q.iter().map(|(t, f, v, l)| (time::to_duration(*t), f, v, l)).collect::<Vec<_>>().serialize(s)
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Queue, D::Error> {
        let all = Vec::<(Duration, Family, VrfId, Vec<Prefix>)>::deserialize(d)?;
        Ok(all.into_iter().map(|(t, f, v, l)| (time::from_duration(t), f, v, l)).collect())
    }
}
