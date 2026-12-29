//! What collectors see of BGP: the monitoring protocol (BMP) and MRT files.
//!
//! While somebody watches a table, changes to it are logged by destination
//! and neighbour. After every round of decisions the log is turned into
//! messages, one per remaining change. A collector that reads too slowly gets
//! the names of what changed queued instead, so its queue is limited by the
//! number of routes and it skips intermediate states.

use super::*;
use crate::bmp::{self, BmpEvent, PeerHeader, Pipe, Reason, Status, StatusList, Targets, HIGH_WATER, LOC_RIB, POST, PRE};
use crate::config::Dump;
use crate::wire::attr::EncodeCtx;
use crate::wire::nlri::{self, Key};
use crate::wire::open::Open;
use crate::wire::update;
use jiff::fmt::strtime;
use jiff::ZonedDateTime;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::fd::AsFd;
use std::time::{SystemTime, UNIX_EPOCH};

/// (destination, neighbour or `LOCAL` for the selected route, path id)
pub type Change = (DestId, PeerId, u32);

/// Destinations handled per round for each collector or file, so that other
/// work is not held up.
const ROUND: u32 = 32768;

#[derive(Default)]
pub struct Monitor {
    targets: Vec<Target>,
    run: u32,
    /// `dump bgp all` and `dump bgp updates`.
    logs: [Option<Log>; 2],
    routes: Option<Routes>,
    /// Selected routes by neighbour, and when they were counted.
    selected: Option<(Instant, HashMap<PeerId, u64>)>,
}

#[cfg(test)]
impl Monitor {
    /// Is a collector connected?
    pub fn watched(&self) -> bool {
        self.targets.iter().any(|t| !t.clients.is_empty())
    }
}

struct Target {
    run: u32,
    vrf: Option<String>,
    conf: Arc<Targets>,
    status: StatusList,
    clients: Vec<Client>,
    stats_at: Option<Instant>,
}

struct Client {
    id: u32,
    remote: SocketAddr,
    outgoing: Option<usize>,
    pipe: Pipe,
    since: Instant,
    views: Vec<View>,
    late: HashSet<(usize, Family, Key, PeerId, u32)>,
    updates: u64,
    mirrored: u64,
    lost: u64,
    /// Mirrored messages were dropped since the last one that was sent.
    losing: bool,
}

/// One instance as a collector sees it.
struct View {
    inst: usize,
    sig: Sig,
    sync: [Sync; NFAM],
}

/// What identifies an instance to collectors.
#[derive(Clone, Copy, PartialEq)]
struct Sig {
    typ: u8,
    distinguisher: [u8; 8],
    asn: u32,
    id: [u8; 4],
}

#[derive(Clone, Copy, PartialEq)]
enum Sync {
    Off,
    /// Destinations below this one have been sent.
    At(DestId),
    Live,
}

/// A route to report.
struct Item<'a> {
    kind: u8,
    peer: PeerId,
    set: u32,
    time: u32,
    key: KeyRef<'a>,
    pid: u32,
}

const WITHDRAW: u32 = u32::MAX;

/// An MRT file with messages as they arrive.
struct Log {
    conf: Dump,
    file: Option<File>,
    next: Option<Instant>,
}

/// `dump bgp routes-mrt`
struct Routes {
    conf: Dump,
    next: Option<Instant>,
    job: Option<Job>,
}

/// A table dump in progress.
struct Job {
    w: BufWriter<File>,
    index: HashMap<PeerId, u16>,
    family: Family,
    at: DestId,
    seq: u32,
}

/// MRT files for another process, which has the configuration.
#[derive(Serialize, Deserialize)]
struct DumpState {
    /// Which of the three.
    kind: usize,
    #[serde(with = "handover::maybe_time")]
    next: Option<Instant>,
}

fn unix() -> (u32, u32) {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    (t.as_secs() as u32, t.subsec_micros())
}

impl Client {
    fn send(&self, d: Vec<u8>) {
        if !d.is_empty() {
            self.pipe.send(d.into());
        }
    }
    fn full(&self) -> bool {
        self.pipe.queued.load(Relaxed) >= HIGH_WATER
    }
}

impl Target {
    fn watches(&self, vrf: &Option<String>) -> bool {
        self.vrf == *vrf || self.conf.import.contains(vrf)
    }
}

impl Engine {
    // ---- configuration and connections ---------------------------------

    pub(super) fn monitor_configure(&mut self) {
        let conf = self.conf.clone();
        let wanted: Vec<(&Option<String>, &Targets)> = conf.instances.iter().flat_map(|i| i.bmp.iter().map(move |t| (&i.vrf, t))).collect();
        let ctl = &self.ctl;
        self.mon.targets.retain(|t| {
            // New addresses need new connections.
            let keep = wanted.iter().any(|(v, n)| **v == t.vrf && n.name == t.conf.name && n.listen == t.conf.listen && n.connect == t.conf.connect);
            if !keep {
                let _ = ctl.send(Ctl::Bmp { run: t.run, conf: None });
            }
            keep
        });
        for (vrf, n) in wanted {
            match self.mon.targets.iter_mut().find(|t| t.vrf == *vrf && t.conf.name == n.name) {
                Some(t) if *t.conf == *n => {}
                Some(t) => {
                    if t.conf.stats != n.stats {
                        t.stats_at = n.stats.map(|s| Instant::now() + Duration::from_millis(s as u64));
                    }
                    for f in (0..NFAM).filter(|f| t.conf.monitor[*f] != n.monitor[*f]) {
                        let s = if n.monitor[f] == 0 { Sync::Off } else { Sync::At(0) };
                        t.clients.iter_mut().flat_map(|c| c.views.iter_mut()).for_each(|v| v.sync[f] = s);
                    }
                    t.conf = Arc::new(n.clone());
                }
                None => {
                    self.mon.run += 1;
                    let (run, t) = (self.mon.run, Arc::new(n.clone()));
                    let status: StatusList = Arc::new(std::sync::Mutex::new(vec![Status::default(); n.connect.len()]));
                    let _ = self.ctl.send(Ctl::Bmp { run, conf: Some((t.clone(), status.clone())) });
                    self.mon.targets.push(Target {
                        run,
                        vrf: vrf.clone(),
                        stats_at: n.stats.map(|s| Instant::now() + Duration::from_millis(s as u64)),
                        conf: t,
                        status,
                        clients: vec![],
                    });
                }
            }
        }
        for (i, d) in conf.dumps.iter().take(2).enumerate() {
            if self.mon.logs[i].as_ref().map(|l| &l.conf) != d.as_ref() {
                self.mon.logs[i] = d.clone().map(|conf| Log { file: open(&conf), next: after(&conf), conf });
            }
        }
        if self.mon.routes.as_ref().map(|r| &r.conf) != conf.dumps[2].as_ref() {
            self.mon.routes = conf.dumps[2].clone().map(|conf| Routes { next: after(&conf), conf, job: None });
            if self.mon.routes.as_ref().is_some_and(|r| r.next.is_none()) {
                self.dump_routes();
            }
        }
        self.monitor_views();
    }

    /// Another process goes on with the files. A table dump that is not complete begins again.
    pub(super) fn dumps_export(&self, to: &mut handover::Writer) -> std::io::Result<()> {
        for (kind, l) in self.mon.logs.iter().enumerate() {
            let Some(l) = l else { continue };
            let fd: Vec<_> = l.file.iter().map(|f| f.as_fd()).collect();
            to.put_with("dump", &DumpState { kind, next: l.next }, &fd)?;
        }
        if let Some(r) = &self.mon.routes {
            to.put("dump", &DumpState { kind: 2, next: if r.job.is_some() { Some(Instant::now()) } else { r.next } })?;
        }
        Ok(())
    }

    /// Before `monitor_configure`, which opens what is missing.
    pub(super) fn dump_adopt(&mut self, mut r: handover::Record) -> std::io::Result<()> {
        let s: DumpState = r.get()?;
        let Some(conf) = self.conf.dumps.get(s.kind).cloned().flatten() else { return Ok(()) };
        if s.kind < 2 {
            self.mon.logs[s.kind] = Some(Log { conf, file: r.fds.pop().map(File::from), next: s.next });
        } else {
            self.mon.routes = Some(Routes { conf, next: s.next, job: None });
        }
        Ok(())
    }

    pub(super) fn bmp_event(&mut self, ev: BmpEvent) {
        match ev {
            BmpEvent::Up { run, id, remote, outgoing, pipe } => {
                let pol = &self.conf.policies;
                let Some(t) = self.mon.targets.iter_mut().find(|t| t.run == run) else { return };
                let ip = remote.ip().to_canonical();
                if let Some(l) = &t.conf.acl[ip.is_ipv6() as usize] {
                    if pol.prefix_lists.contains_key(&(ip.is_ipv6(), l.clone())) && !pol.prefix_permitted(l, &Prefix::host(ip)) {
                        module_api::info!("bmp: {remote} refused by access list {}", &l[4..]);
                        return;
                    }
                }
                module_api::info!("bmp: {remote} connected");
                let c = Client {
                    id,
                    remote,
                    outgoing,
                    pipe,
                    since: Instant::now(),
                    views: vec![],
                    late: HashSet::new(),
                    updates: 0,
                    mirrored: 0,
                    lost: 0,
                    losing: false,
                };
                c.send(bmp::initiation(&self.hostname));
                t.clients.push(c);
            }
            BmpEvent::Down { run, id } => {
                if let Some(t) = self.mon.targets.iter_mut().find(|t| t.run == run) {
                    t.clients.retain(|c| c.id != id);
                }
            }
        }
        self.monitor_views();
    }

    /// Which instances every collector should see now. Tells collectors
    /// about instances that came, went or changed.
    pub(super) fn monitor_views(&mut self) {
        let sigs: Vec<Option<Sig>> = (0..self.insts.len()).map(|i| self.sig(i)).collect();
        let mut targets = std::mem::take(&mut self.mon.targets);
        for t in &mut targets {
            let want: Vec<usize> = (0..self.insts.len()).filter(|i| sigs[*i].is_some() && t.watches(&self.insts[*i].conf.vrf)).collect();
            for c in &mut t.clients {
                let mut o = vec![];
                c.views.retain(|v| {
                    let keep = want.contains(&v.inst) && sigs[v.inst] == Some(v.sig);
                    if !keep {
                        for p in self.live_peers().filter(|p| p.inst == v.inst && p.sess.is_some()) {
                            bmp::message(&mut o, bmp::PEER_DOWN, Some((&header(&v.sig, p), unix())), |o| bmp::peer_down(o, Reason::Local));
                        }
                        self.loc_rib_state(v.inst, &v.sig, false, &mut o);
                    }
                    keep
                });
                for i in &want {
                    if c.views.iter().any(|v| v.inst == *i) {
                        continue;
                    }
                    let sig = sigs[*i].expect("filtered");
                    self.loc_rib_state(*i, &sig, true, &mut o);
                    for p in self.live_peers().filter(|p| p.inst == *i) {
                        peer_up(&sig, p, &mut o);
                    }
                    let sync = std::array::from_fn(|f| if t.conf.monitor[f] == 0 { Sync::Off } else { Sync::At(0) });
                    c.views.push(View { inst: *i, sig, sync });
                }
                c.send(o);
            }
        }
        self.mon.targets = targets;
        for i in 0..self.insts.len() {
            for f in FAMILIES {
                let w = self.watched(i, f);
                if let Some(t) = &mut self.insts[i].tabs[f as usize] {
                    t.watch = w;
                    if w == 0 {
                        t.log = vec![];
                    }
                }
            }
        }
        for p in self.live_peers() {
            p.stats.tap.store(self.taps(p), Relaxed);
        }
        self.mark();
    }

    /// What collectors want to know about a table.
    pub(super) fn watched(&self, i: usize, f: Family) -> u8 {
        let vrf = &self.insts[i].conf.vrf;
        let live = self.mon.targets.iter().filter(|t| !t.clients.is_empty() && t.watches(vrf));
        live.fold(0, |w, t| w | t.conf.monitor[f as usize])
    }

    /// Does somebody want the messages of this neighbour?
    pub(super) fn taps(&self, p: &Peer) -> bool {
        let vrf = &self.insts[p.inst].conf.vrf;
        self.mon.logs.iter().any(|l| l.is_some()) || self.mon.targets.iter().any(|t| t.conf.mirror && !t.clients.is_empty() && t.watches(vrf))
    }

    /// `None` while there is nothing to see of the instance.
    fn sig(&self, i: usize) -> Option<Sig> {
        let n = &self.insts[i];
        if !n.vrf_ready || !self.conf.instances.iter().any(|x| x.vrf == n.conf.vrf) {
            return None;
        }
        let rd = [Family::V4Unicast, Family::V6Unicast].iter().find_map(|f| n.conf.af[*f as usize].vpn.rd);
        let distinguisher = match (&n.conf.vrf, rd) {
            (None, _) => [0; 8],
            (_, Some(rd)) => rd.0,
            _ => (n.vrf.0 as u64).to_be_bytes(),
        };
        let typ = if n.conf.vrf.is_none() { bmp::TYPE_GLOBAL } else { bmp::TYPE_RD };
        Some(Sig { typ, distinguisher, asn: n.conf.asn, id: n.router_id.octets() })
    }

    /// Peer Up or Down for the Loc-RIB of an instance (RFC 9069).
    fn loc_rib_state(&self, i: usize, sig: &Sig, up: bool, o: &mut Vec<u8>) {
        let h = loc_rib(sig);
        let name = self.insts[i].conf.vrf.as_deref().unwrap_or("global");
        let conf = &self.insts[i].conf;
        if up {
            let families = FAMILIES.iter().copied().filter(|f| conf.peers.values().any(|p| p.af[*f as usize].is_some())).collect();
            let open = Open { asn: sig.asn, hold: 180, router_id: sig.id, as4: true, families, ..Default::default() }.encode();
            bmp::message(o, bmp::PEER_UP, Some((&h, unix())), |o| {
                bmp::peer_up(o, None, &open, &open);
                bmp::tlv(o, 3, name.as_bytes());
            });
        } else {
            bmp::message(o, bmp::PEER_DOWN, Some((&h, unix())), |o| {
                bmp::peer_down(o, Reason::LocRib);
                bmp::tlv(o, 3, name.as_bytes());
            });
        }
    }

    fn tell(&self, inst: usize, f: impl Fn(&Sig, &mut Vec<u8>)) {
        for c in self.mon.targets.iter().flat_map(|t| &t.clients) {
            for v in c.views.iter().filter(|v| v.inst == inst) {
                let mut o = vec![];
                f(&v.sig, &mut o);
                c.send(o);
            }
        }
    }

    /// A session came up.
    pub(super) fn monitor_up(&mut self, id: PeerId) {
        let p = self.peer(id);
        p.stats.tap.store(self.taps(p), Relaxed);
        self.tell(p.inst, |s, o| peer_up(s, p, o));
        self.state_change(id, 5, 6);
    }

    /// A session is about to end.
    pub(super) fn monitor_down(&mut self, id: PeerId, why: &Down) {
        let p = self.peer(id);
        let r = || match why {
            Down::Sent(n) | Down::Shutdown(n) => Reason::Sent(n),
            Down::Received(n) => Reason::Received(n),
            Down::Lost("connection closed by peer" | "connection failed") => Reason::Remote,
            Down::Lost(_) => Reason::Local,
        };
        self.tell(p.inst, |s, o| bmp::message(o, bmp::PEER_DOWN, Some((&header(s, p), unix())), |o| bmp::peer_down(o, r())));
        self.state_change(id, 6, 1);
    }

    // ---- routes --------------------------------------------------------

    /// Send what changed, and more of the tables that collectors do not have yet.
    pub(super) fn monitor(&mut self) {
        let mut targets = std::mem::take(&mut self.mon.targets);
        for i in 0..self.insts.len() {
            for f in FAMILIES {
                let Some(tab) = self.insts[i].tabs[f as usize].as_mut().filter(|t| !t.log.is_empty()) else { continue };
                let mut log = std::mem::take(&mut tab.log);
                log.sort_unstable();
                log.dedup();
                let tab = self.insts[i].tabs[f as usize].as_ref().unwrap();
                for t in &mut targets {
                    let flags = t.conf.monitor[f as usize];
                    for c in &mut t.clients {
                        let Some(v) = c.views.iter().find(|v| v.inst == i) else { continue };
                        let below = match v.sync[f as usize] {
                            Sync::Off => continue,
                            Sync::At(d) => d,
                            Sync::Live => DestId::MAX,
                        };
                        let new = log.iter().filter(|x| x.0 < below);
                        if c.full() || !c.late.is_empty() {
                            c.late.extend(new.map(|x| (i, f, tab.t.key(x.0).to_key(), x.1, x.2)));
                            continue;
                        }
                        let mut items = vec![];
                        for x in new {
                            self.changed(tab, Some(x.0), tab.t.key(x.0), x.1, x.2, flags, &mut items);
                        }
                        let (o, n) = self.encode(&v.sig, f, items);
                        c.updates += n;
                        c.send(o);
                    }
                }
            }
        }
        let mut more = false;
        for t in &mut targets {
            for c in &mut t.clients {
                if c.full() {
                    continue; // continues when the queue is shorter
                }
                self.catch_up(&t.conf, c);
                more |= !c.late.is_empty();
                for k in 0..c.views.len() {
                    if let Some((f, at)) = FAMILIES.iter().find_map(|f| match c.views[k].sync[*f as usize] {
                        Sync::At(d) => Some((*f, d)),
                        _ => None,
                    }) {
                        self.sync(&t.conf, c, k, f, at);
                        more = true;
                        break;
                    }
                }
            }
        }
        self.mon.targets = targets;
        more |= self.dump_more();
        if more {
            self.mark();
        }
    }

    /// Send changes from the time when the collector was too slow.
    fn catch_up(&self, conf: &Targets, c: &mut Client) {
        let some: Vec<_> = c.late.iter().take(ROUND as usize).cloned().collect();
        for x in &some {
            c.late.remove(x);
        }
        for (k, v) in c.views.iter().enumerate() {
            for f in FAMILIES {
                let Some(tab) = &self.insts[v.inst].tabs[f as usize] else { continue };
                let mut items = vec![];
                for (_, _, key, peer, pid) in some.iter().filter(|x| x.0 == v.inst && x.1 == f) {
                    let d = tab.t.find(key.as_ref());
                    // Not announced yet, or it will be later.
                    if matches!(c.views[k].sync[f as usize], Sync::Off) || matches!((c.views[k].sync[f as usize], d), (Sync::At(n), Some(d)) if d >= n) {
                        continue;
                    }
                    self.changed(tab, d, key.as_ref(), *peer, *pid, conf.monitor[f as usize], &mut items);
                }
                let (o, n) = self.encode(&v.sig, f, items);
                c.updates += n;
                c.send(o);
            }
        }
    }

    /// Send the next part of a table.
    fn sync(&self, conf: &Targets, c: &mut Client, k: usize, f: Family, at: DestId) {
        let (inst, sig) = (c.views[k].inst, c.views[k].sig);
        let flags = conf.monitor[f as usize];
        let tab = self.insts[inst].tabs[f as usize].as_deref();
        let slots = tab.map_or(0, |t| t.t.slots() as u32);
        let end = slots.min(at + ROUND);
        let mut items = vec![];
        for d in at..end {
            let tab = tab.expect("has slots");
            if !tab.t.used(d) {
                continue;
            }
            for p in tab.t.paths(d) {
                if p.peer != LOCAL && self.peers[p.peer as usize].as_ref().is_some_and(|x| x.sess.is_some()) {
                    let one = flags & if p.flags & P_FILTERED != 0 { PRE } else { PRE | POST };
                    self.changed(tab, Some(d), tab.t.key(d), p.peer, p.path_id, one, &mut items);
                }
            }
            if flags & LOC_RIB != 0 && tab.t.dest(d).best != NO_BEST {
                self.changed(tab, Some(d), tab.t.key(d), LOCAL, 0, flags, &mut items);
            }
        }
        let (mut o, n) = self.encode(&sig, f, items);
        c.updates += n;
        if end < slots {
            c.views[k].sync[f as usize] = Sync::At(end);
        } else {
            c.views[k].sync[f as usize] = Sync::Live;
            let eor = end_of_rib(f);
            let mut mark = |h: &PeerHeader| {
                bmp::message(&mut o, bmp::ROUTE_MONITORING, Some((h, (0, 0))), |o| o.extend_from_slice(&eor));
                c.updates += 1;
            };
            for p in self.live_peers().filter(|p| p.inst == inst && p.active(f)) {
                let h = header(&sig, p);
                if flags & PRE != 0 {
                    mark(&h);
                }
                if flags & POST != 0 {
                    mark(&PeerHeader { post: true, ..h });
                }
            }
            if flags & LOC_RIB != 0 {
                mark(&loc_rib(&sig));
            }
        }
        c.send(o);
    }

    /// The present state of a route that changed.
    #[allow(clippy::too_many_arguments)]
    fn changed<'a>(&self, tab: &Tab, d: Option<DestId>, key: KeyRef<'a>, peer: PeerId, pid: u32, flags: u8, out: &mut Vec<Item<'a>>) {
        let paths = d.map_or(&[][..], |d| tab.t.paths(d));
        let mut add = |kind, x: Option<(u32, u32)>| {
            let (set, time) = x.unwrap_or((WITHDRAW, 0));
            out.push(Item { kind, peer, set, time, key, pid });
        };
        if peer == LOCAL {
            if flags & LOC_RIB != 0 {
                add(LOC_RIB, d.and_then(|d| paths.get(tab.t.dest(d).best as usize)).map(|p| (p.attr, p.time)));
            }
            return;
        }
        // The end of a session says it all for its routes.
        let Some(p) = self.peers[peer as usize].as_ref().filter(|p| p.sess.is_some()) else { return };
        let path = paths.iter().find(|x| x.peer == peer && x.path_id == pid);
        if flags & POST != 0 {
            add(POST, path.filter(|x| x.flags & P_FILTERED == 0).map(|p| (p.attr, p.time)));
        }
        if flags & PRE != 0 && p.af(tab.t.family).is_some_and(|a| a.soft_reconfig) {
            add(PRE, path.map(|p| (self.store.raw(p.attr), p.time)));
        }
    }

    /// Route Monitoring messages, and how many.
    fn encode(&self, sig: &Sig, f: Family, mut items: Vec<Item>) -> (Vec<u8>, u64) {
        let (mut out, mut n) = (vec![], 0);
        // Withdrawals first.
        items.sort_unstable_by_key(|i| (i.kind, i.peer, i.set.wrapping_add(1), i.time));
        for run in items.chunk_by(|a, b| (a.kind, a.peer, a.set, a.time) == (b.kind, b.peer, b.set, b.time)) {
            let x = &run[0];
            let (mut h, mut ap, mut ibgp) = (loc_rib(sig), false, true);
            if x.kind != LOC_RIB {
                let p = self.peer(x.peer);
                h = PeerHeader { post: x.kind == POST, ..header(sig, p) };
                ap = p.sess.as_ref().is_some_and(|s| s.neg.addpath_rx.contains(&f));
                ibgp = p.kind != PeerKind::Ebgp;
            }
            let pid = |i: &Item| ap.then_some(i.pid);
            let mut pk = Packed::default();
            let time = if x.set == WITHDRAW {
                let w = |i: &Item, o: &mut Vec<u8>| nlri::encode(f, i.key, pid(i), 0x800000, None, o);
                update::build_withdraw(f, wire::MAX_MSG, run, w, &mut pk);
                unix()
            } else {
                let a = &self.store.get(x.set).attrs;
                let bare;
                let a = if scope::is_link_local(a.nexthop) || a.x().nh_ll.is_some() {
                    bare = without_scope(a);
                    &bare
                } else {
                    a
                };
                let ctx = EncodeCtx { as4: true, ibgp: ibgp || a.has(attr::F_LOCAL_PREF) };
                let raw = (!a.x().nlri.is_empty()).then(|| &a.x().nlri[..]);
                let w = |i: &Item, o: &mut Vec<u8>| nlri::encode(f, i.key, pid(i), a.label, raw, o);
                let long: Vec<&Item> = update::build_announce(a, f, ctx, wire::MAX_MSG, false, run, w, &mut pk).into_iter().map(|i| &run[i]).collect();
                update::build_announce(a, f, ctx, wire::MAX_EXT_MSG, false, &long, |i, o| w(i, o), &mut pk);
                (self.clock(x.time), 0)
            };
            let mut d = &pk.data[..];
            while d.len() > 18 {
                let (m, rest) = d.split_at(u16::from_be_bytes([d[16], d[17]]) as usize);
                bmp::message(&mut out, bmp::ROUTE_MONITORING, Some((&h, time)), |o| o.extend_from_slice(m));
                n += 1;
                d = rest;
            }
        }
        (out, n)
    }

    /// Unix time of an engine time stamp.
    fn clock(&self, t: u32) -> u32 {
        unix().0.saturating_sub(self.now()).saturating_add(t)
    }

    // ---- timers --------------------------------------------------------

    pub(super) fn monitor_tick(&mut self) {
        let sigs: Vec<Option<Sig>> = (0..self.insts.len()).map(|i| self.sig(i)).collect();
        let stale = |t: &Target| {
            let n = (0..self.insts.len()).filter(|i| sigs[*i].is_some() && t.watches(&self.insts[*i].conf.vrf)).count();
            t.clients.iter().any(|c| c.views.len() != n || c.views.iter().any(|v| sigs[v.inst] != Some(v.sig)))
        };
        if self.mon.targets.iter().any(stale) {
            self.monitor_views();
        }
        let now = Instant::now();
        for l in self.mon.logs.iter_mut().flatten() {
            if l.next.is_some_and(|t| t <= now) {
                l.file = open(&l.conf);
                l.next = after(&l.conf);
            }
        }
        if let Some(r) = self.mon.routes.as_mut().filter(|r| r.next.is_some_and(|t| t <= now)) {
            r.next = after(&r.conf);
            self.dump_routes();
        }
        self.monitor_stats();
    }

    pub(super) fn monitor_stats(&mut self) {
        let now = Instant::now();
        let mut targets = std::mem::take(&mut self.mon.targets);
        for t in targets.iter_mut().filter(|t| t.stats_at.is_some_and(|x| x <= now)) {
            t.stats_at = t.conf.stats.map(|s| now + Duration::from_millis(s as u64));
            if t.clients.is_empty() {
                continue;
            }
            // Counting needs a walk through all tables.
            if self.mon.selected.as_ref().is_none_or(|s| s.0.elapsed() > Duration::from_secs(5)) {
                self.mon.selected = Some((now, self.selected()));
            }
            let selected = &self.mon.selected.as_ref().expect("just set").1;
            for c in &t.clients {
                let mut o = vec![];
                for v in &c.views {
                    let all: u64 = selected.iter().filter(|(p, _)| **p == LOCAL || self.peers[**p as usize].as_ref().is_some_and(|p| p.inst == v.inst)).map(|x| x.1).sum();
                    statistics(&mut o, &loc_rib(&v.sig), &[0; REJECTS], t.conf.experimental, 0, all);
                    for p in self.live_peers().filter(|p| p.inst == v.inst && p.sess.is_some()) {
                        let mut r = [0; REJECTS];
                        for (x, y) in r.iter_mut().zip(&p.stats.rejects) {
                            *x = y.load(Relaxed);
                        }
                        r[MALFORMED] = p.errors as u32;
                        let paths = p.count.iter().map(|c| c.paths as u64).sum();
                        statistics(&mut o, &header(&v.sig, p), &r, t.conf.experimental, paths, selected.get(&p.id).copied().unwrap_or(0));
                    }
                }
                c.send(o);
            }
        }
        self.mon.targets = targets;
    }

    /// Selected routes by neighbour.
    fn selected(&self) -> HashMap<PeerId, u64> {
        let mut n = vec![0; self.peers.len()];
        for t in self.insts.iter().flat_map(|i| i.tabs.iter().flatten()) {
            for d in 0..t.t.slots() as u32 {
                if let Some(p) = t.t.paths(d).get(t.t.dest(d).best as usize) {
                    n[p.peer as usize] += 1;
                }
            }
        }
        n.into_iter().enumerate().filter(|x| x.1 > 0).map(|(i, n)| (i as PeerId, n)).collect()
    }

    // ---- received messages ---------------------------------------------

    /// Messages as they came from a neighbour.
    pub(super) fn tap(&mut self, id: PeerId, data: &[u8]) {
        let time = unix();
        let mut targets = std::mem::take(&mut self.mon.targets);
        let p = self.peer(id);
        let vrf = &self.insts[p.inst].conf.vrf;
        let limit = |t: &Target| self.conf.instances.iter().find(|i| i.vrf == t.vrf).and_then(|i| i.bmp_mirror_limit).unwrap_or(usize::MAX);
        for t in targets.iter_mut().filter(|t| t.conf.mirror && t.watches(vrf)) {
            let limit = limit(t).min(8 * HIGH_WATER);
            for c in &mut t.clients {
                let Some(sig) = c.views.iter().find(|v| v.inst == p.inst).map(|v| v.sig) else { continue };
                let h = header(&sig, p);
                if c.pipe.queued.load(Relaxed) > limit {
                    c.lost += messages(data).count() as u64;
                    c.losing = true;
                    continue;
                }
                let mut o = vec![];
                if std::mem::take(&mut c.losing) {
                    bmp::message(&mut o, bmp::MIRRORING, Some((&h, time)), |o| bmp::tlv(o, 1, &[0, 1]));
                }
                for m in messages(data) {
                    bmp::message(&mut o, bmp::MIRRORING, Some((&h, time)), |o| bmp::tlv(o, 0, m));
                    c.mirrored += 1;
                }
                c.send(o);
            }
        }
        self.mon.targets = targets;
        for k in 0..2 {
            if self.mon.logs[k].as_ref().is_none_or(|l| l.file.is_none()) {
                continue;
            }
            let p = self.peer(id);
            let Some(s) = &p.sess else { continue };
            let ap = s.neg.addpath_rx.iter().any(|f| matches!(f, Family::V4Unicast | Family::V6Unicast));
            let sub = match (s.neg.as4, ap) {
                (true, false) => 4,
                (true, true) => 9,
                (false, false) => 1,
                (false, true) => 8,
            };
            let mut o = vec![];
            for m in messages(data).filter(|m| k == 0 || m[18] == wire::MSG_UPDATE) {
                self.mrt(k, &mut o, time, sub, |o| {
                    ends(o, p, s.neg.as4);
                    o.extend_from_slice(m);
                });
            }
            self.append(k, &o);
        }
    }

    fn state_change(&mut self, id: PeerId, from: u16, to: u16) {
        if self.mon.logs[0].is_some() {
            let mut o = vec![];
            self.mrt(0, &mut o, unix(), 5, |o| {
                ends(o, self.peer(id), true);
                o.extend_from_slice(&from.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
            });
            self.append(0, &o);
        }
    }

    /// Append a BGP4MP record.
    fn mrt(&self, log: usize, o: &mut Vec<u8>, time: (u32, u32), sub: u16, body: impl FnOnce(&mut Vec<u8>)) {
        let et = self.mon.logs[log].as_ref().is_some_and(|l| l.conf.et);
        record(o, time.0, if et { 17 } else { 16 }, sub, |o| {
            if et {
                o.extend_from_slice(&time.1.to_be_bytes());
            }
            body(o);
        });
    }

    fn append(&mut self, log: usize, data: &[u8]) {
        let Some(l) = &mut self.mon.logs[log] else { return };
        if let Some(Err(e)) = l.file.as_mut().map(|f| f.write_all(data)) {
            module_api::error!("dump to {} stopped: {e}", l.conf.path);
            l.file = None;
        }
    }

    // ---- table dumps ---------------------------------------------------

    /// Start `dump bgp routes-mrt`: the default instance's table.
    fn dump_routes(&mut self) {
        let Some(file) = self.mon.routes.as_ref().and_then(|r| open(&r.conf)) else { return };
        let Some(i) = self.insts.iter().position(|i| i.conf.vrf.is_none()) else { return };
        let mut w = BufWriter::with_capacity(1 << 20, file);
        let peers: Vec<&Peer> = self.live_peers().filter(|p| p.inst == i).collect();
        let mut o = vec![];
        record(&mut o, unix().0, 13, 1, |o| {
            o.extend_from_slice(&self.insts[i].router_id.octets());
            o.extend_from_slice(&[0, 11]);
            o.extend_from_slice(b"VRF default");
            o.extend_from_slice(&(peers.len() as u16 + 1).to_be_bytes());
            // Entry 0 stands for local routes.
            o.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            for p in &peers {
                let a = scope::bare(p.ip());
                o.push(2 | a.is_ipv6() as u8);
                o.extend_from_slice(&p.remote_id);
                put_ip(o, a);
                o.extend_from_slice(&p.remote_as.to_be_bytes());
            }
        });
        let index = peers.iter().enumerate().map(|(n, p)| (p.id, n as u16 + 1)).chain([(LOCAL, 0)]).collect();
        if w.write_all(&o).is_ok() {
            self.mon.routes.as_mut().expect("checked").job = Some(Job { w, index, family: Family::V4Unicast, at: 0, seq: 0 });
            self.mark();
        }
    }

    /// Write more of the table dump. Returns whether there is more to do.
    fn dump_more(&mut self) -> bool {
        let Some(mut j) = self.mon.routes.as_mut().and_then(|r| r.job.take()) else { return false };
        let tab = self.insts.iter().find(|i| i.conf.vrf.is_none()).and_then(|i| i.tabs[j.family as usize].as_deref());
        let slots = tab.map_or(0, |t| t.t.slots() as u32);
        let end = slots.min(j.at + ROUND);
        let mut o = vec![];
        for d in j.at..end {
            let paths = tab.expect("has slots").t.paths(d);
            if !paths.is_empty() {
                self.dump_dest(&mut o, &j, d, paths, tab.expect("has slots"));
                j.seq += 1;
            }
        }
        if j.w.write_all(&o).is_err() {
            module_api::error!("table dump failed");
            return false;
        }
        j.at = end;
        if end == slots {
            if j.family == Family::V6Unicast {
                if j.w.flush().is_err() {
                    module_api::error!("table dump failed");
                }
                return false;
            }
            (j.family, j.at) = (Family::V6Unicast, 0);
        }
        self.mon.routes.as_mut().expect("still there").job = Some(j);
        true
    }

    fn dump_dest(&self, o: &mut Vec<u8>, j: &Job, d: DestId, paths: &[Path], tab: &Tab) {
        let known: Vec<(&Path, u16)> = paths.iter().filter(|p| p.flags & P_FILTERED == 0).filter_map(|p| Some((p, *j.index.get(&p.peer)?))).collect();
        if known.is_empty() {
            return;
        }
        let ap = known.iter().any(|(p, _)| {
            p.peer != LOCAL && self.peers[p.peer as usize].as_ref().and_then(|x| x.sess.as_ref()).is_some_and(|s| s.neg.addpath_rx.contains(&j.family))
        });
        let sub = match (j.family, ap) {
            (Family::V4Unicast, false) => 2,
            (Family::V4Unicast, true) => 8,
            (_, false) => 4,
            (_, true) => 10,
        };
        record(o, unix().0, 13, sub, |o| {
            o.extend_from_slice(&j.seq.to_be_bytes());
            nlri::encode(j.family, tab.t.key(d), None, 0, None, o);
            o.extend_from_slice(&(known.len() as u16).to_be_bytes());
            for (p, index) in known {
                o.extend_from_slice(&index.to_be_bytes());
                o.extend_from_slice(&self.clock(p.time).to_be_bytes());
                if ap {
                    let id = if p.peer == LOCAL { 0 } else { p.path_id };
                    o.extend_from_slice(&id.to_be_bytes());
                }
                let a = without_scope(&self.store.get(p.attr).attrs);
                let at = o.len();
                o.extend_from_slice(&[0, 0]);
                attr::encode_attrs(&a, j.family, EncodeCtx { as4: true, ibgp: true }, o);
                if !attr::classic(j.family, a.nexthop) {
                    // Only the next hop is left of this attribute (RFC 6396 4.3.4).
                    let mut nh = vec![0];
                    attr::mp_nexthop(&a, j.family, &mut nh);
                    nh[0] = nh.len() as u8 - 1;
                    attr::push_attr(o, 0x80, attr::MP_REACH, &nh);
                }
                let l = (o.len() - at - 2) as u16;
                o[at..at + 2].copy_from_slice(&l.to_be_bytes());
            }
        });
    }

    // ---- display -------------------------------------------------------

    pub(super) fn show_bmp(&self) -> String {
        let mut o = String::new();
        for i in &self.conf.instances {
            let targets: Vec<&Target> = self.mon.targets.iter().filter(|t| t.vrf == i.vrf).collect();
            if targets.is_empty() && i.bmp_mirror_limit.is_none() {
                continue;
            }
            let _ = writeln!(o, "BMP state for BGP VRF {}:\n", i.vrf.as_deref().unwrap_or("default"));
            if let Some(l) = i.bmp_mirror_limit {
                let _ = writeln!(o, "  Route Mirroring {l:>9} bytes buffer size limit\n");
            }
            for t in targets {
                let c = &t.conf;
                let _ = writeln!(o, "  Targets \"{}\":\n    Route Mirroring {}abled", c.name, if c.mirror { "en" } else { "dis" });
                for f in FAMILIES.iter().filter(|f| c.monitor[**f as usize] != 0) {
                    let m = c.monitor[*f as usize];
                    let _ = write!(o, "    Route Monitoring {}", f.name());
                    for (b, n) in [(PRE, "pre-policy"), (POST, "post-policy"), (LOC_RIB, "loc-rib")] {
                        if m & b != 0 {
                            let _ = write!(o, " {n}");
                        }
                    }
                    o.push('\n');
                }
                o += "    Listeners:\n";
                for l in &c.listen {
                    let _ = writeln!(o, "      {l}");
                }
                let mut rows = vec![["remote", "state", "", "timer", "local"].map(String::from).to_vec()];
                let status = t.status.lock().unwrap_or_else(PoisonError::into_inner);
                for (n, (a, s)) in c.connect.iter().zip(status.iter()).enumerate() {
                    let up = t.clients.iter().find(|c| c.outgoing == Some(n));
                    let timer = match (up, s.retry_at) {
                        (Some(c), _) => show::uptime(c.since.elapsed().as_secs()),
                        (_, Some(at)) => show::uptime(at.saturating_duration_since(Instant::now()).as_secs()),
                        _ => String::new(),
                    };
                    let note = up.map_or(s.error.clone(), |c| c.remote.to_string());
                    let local = s.local.map_or("(unspec)".into(), |l| l.to_string());
                    rows.push(vec![format!("{}:{}", a.host, a.port), s.state.into(), note, timer, local]);
                }
                let _ = write!(o, "\n    Outbound connections:\n{}", columns(&rows));
                let _ = writeln!(o, "\n    {} connected clients:", t.clients.len());
                let mut rows = vec![["remote", "uptime", "MonSent", "MirrSent", "MirrLost", "ByteSent", "ByteQ"].map(String::from).to_vec()];
                for c in &t.clients {
                    let q = c.pipe.queued.load(Relaxed);
                    rows.push(vec![
                        c.remote.to_string(),
                        show::uptime(c.since.elapsed().as_secs()),
                        c.updates.to_string(),
                        c.mirrored.to_string(),
                        c.lost.to_string(),
                        c.pipe.sent.load(Relaxed).to_string(),
                        q.to_string(),
                    ]);
                }
                let _ = writeln!(o, "{}", columns(&rows));
            }
        }
        o
    }
}

use std::sync::PoisonError;

fn columns(rows: &[Vec<String>]) -> String {
    let w: Vec<usize> = (0..rows[0].len()).map(|i| rows.iter().map(|r| r[i].len()).max().unwrap_or(0)).collect();
    let mut o = String::new();
    for (n, r) in rows.iter().enumerate() {
        let l: Vec<String> = r.iter().zip(&w).map(|(c, w)| format!("{c:<w$}")).collect();
        let _ = writeln!(o, "      {}", l.join("  ").trim_end());
        if n == 0 {
            let _ = writeln!(o, "      {}", "-".repeat(w.iter().sum::<usize>() + 2 * (w.len() - 1)));
        }
    }
    o
}

fn header(s: &Sig, p: &Peer) -> PeerHeader {
    PeerHeader { typ: s.typ, post: false, distinguisher: s.distinguisher, addr: Some(scope::bare(p.ip())), asn: p.remote_as, id: p.remote_id }
}

fn loc_rib(s: &Sig) -> PeerHeader {
    PeerHeader { typ: bmp::TYPE_LOC_RIB, post: false, distinguisher: s.distinguisher, addr: None, asn: s.asn, id: s.id }
}

fn peer_up(sig: &Sig, p: &Peer, o: &mut Vec<u8>) {
    let Some(s) = &p.sess else { return };
    let since = unix().0.saturating_sub(s.since.elapsed().as_secs() as u32);
    bmp::message(o, bmp::PEER_UP, Some((&header(sig, p), (since, 0))), |o| {
        bmp::peer_up(o, Some((s.local, s.remote)), &s.neg.opens.0, &s.neg.opens.1);
        if !p.conf.description.is_empty() {
            bmp::tlv(o, 0, p.conf.description.as_bytes());
        }
    });
}

fn statistics(o: &mut Vec<u8>, h: &PeerHeader, r: &[u32; REJECTS], experimental: bool, adj_in: u64, loc_rib: u64) {
    bmp::message(o, bmp::STATISTICS, Some((h, unix())), |o| {
        let list = [(0, FILTERED), (4, AS_LOOP), (5, ORIGINATOR_LOOP), (3, CLUSTER_LOOP), (2, UNKNOWN_WITHDRAW), (11, MALFORMED), (65531, OWN_NEXTHOP)];
        let n = if experimental { list.len() } else { list.len() - 1 };
        o.extend_from_slice(&(n as u32 + 2).to_be_bytes());
        for (t, i) in &list[..n] {
            bmp::tlv(o, *t, &r[*i].to_be_bytes());
        }
        bmp::tlv(o, 7, &adj_in.to_be_bytes());
        bmp::tlv(o, 8, &loc_rib.to_be_bytes());
    });
}

fn without_scope(a: &Attrs) -> Attrs {
    let mut a = a.clone();
    a.nexthop = scope::bare(a.nexthop);
    if let Some(l) = a.x().nh_ll {
        if let IpAddr::V6(l) = scope::bare(IpAddr::V6(l.into())) {
            a.edit_extra(|x| x.nh_ll = Some(l.octets()));
        }
    }
    a
}

/// The single messages in a piece of the stream.
fn messages(mut d: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let l = u16::from_be_bytes([*d.get(16)?, *d.get(17)?]) as usize;
        let (m, rest) = d.split_at_checked(l.max(19))?;
        d = rest;
        Some(m)
    })
}

// ---- MRT (RFC 6396) ----------------------------------------------------

fn record(o: &mut Vec<u8>, time: u32, typ: u16, sub: u16, body: impl FnOnce(&mut Vec<u8>)) {
    o.extend_from_slice(&time.to_be_bytes());
    o.extend_from_slice(&typ.to_be_bytes());
    o.extend_from_slice(&sub.to_be_bytes());
    let at = o.len();
    o.extend_from_slice(&[0; 4]);
    body(o);
    let l = (o.len() - at - 4) as u32;
    o[at..at + 4].copy_from_slice(&l.to_be_bytes());
}

fn put_ip(o: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => o.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => o.extend_from_slice(&a.octets()),
    }
}

/// AS numbers and addresses of both ends of a session.
fn ends(o: &mut Vec<u8>, p: &Peer, as4: bool) {
    let mine = p.sess.as_ref().map_or(0, |s| s.neg.local_as);
    for a in [p.remote_as, mine] {
        if as4 {
            o.extend_from_slice(&a.to_be_bytes());
        } else {
            o.extend_from_slice(&u16::try_from(a).unwrap_or(crate::wire::aspath::AS_TRANS as u16).to_be_bytes());
        }
    }
    let remote = scope::bare(p.ip());
    let local = p.sess.as_ref().map(|s| s.local.ip()).filter(|a| a.is_ipv4() == remote.is_ipv4());
    let ifindex = p.sess.as_ref().map_or(0, |s| s.ifindex);
    o.extend_from_slice(&(ifindex as u16).to_be_bytes());
    o.extend_from_slice(&[0, 1 + remote.is_ipv6() as u8]);
    put_ip(o, remote);
    put_ip(o, local.unwrap_or(if remote.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }));
}

/// Open the file of a dump; its name may contain date and time (strftime).
fn open(d: &Dump) -> Option<File> {
    // What it does not know stays as it is.
    let c = strtime::Config::new().lenient(true);
    let path = strtime::BrokenDownTime::from(&ZonedDateTime::now()).to_string_with_config(&c, &d.path).ok()?;
    let path = std::path::Path::new(&path);
    // The file is that of the process whose configuration is being tried.
    if module_api::context::is_dry_run() {
        return None;
    }
    match File::create(path) {
        Ok(f) => Some(f),
        Err(e) => {
            module_api::error!("cannot dump to {}: {e}", path.display());
            None
        }
    }
}

/// When to start the next file. Intervals that divide a day count from midnight.
fn after(d: &Dump) -> Option<Instant> {
    let mut i = d.interval;
    if i == 0 {
        return None;
    }
    if i < 86400 && 86400 % i == 0 {
        let t = ZonedDateTime::now();
        let day = t.second() as u32 + 60 * t.minute() as u32 + 3600 * t.hour() as u32;
        i -= day % i;
    }
    Some(Instant::now() + Duration::from_secs(i as u64))
}
