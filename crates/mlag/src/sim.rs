//! Two routers in simulated time, with a RIB that only pretends.

use crate::config::Config;
use crate::engine::{Engine, Out, Verdict};
use crate::wire::{Message, Way};
use mlag_api::{Entry, EntryKey, Pair, Role};
use proto_rt::Rng;
use rib_api::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

mod proof;

const STEP: Duration = Duration::from_millis(10);

thread_local! {
    /// Every so many steps both processes are replaced.
    static HANDOVERS: Cell<u32> = const { Cell::new(0) };
}

#[derive(Clone)]
struct Router {
    e: Engine,
    n: u8,
    alive: bool,
    /// The kernel: what is in effect, what is about to be, and the end of the bond.
    setup: Option<MlagSetup>,
    next: Option<MlagSetup>,
    /// It was to send nothing to its hosts itself, be it for a moment.
    hushed: bool,
    cable: bool,
    partner: Mac,
    up: bool,
    age: u64,
    /// The process has not heard of it yet.
    applied: Option<MlagSetup>,
    /// It was replaced in the last step.
    paused: bool,
    /// Sent, to arrive with the next step.
    line: VecDeque<Message>,
    hosts: BTreeMap<(u16, Mac), MlagPlace>,
    old: BTreeSet<(u16, Mac)>,
    pim: [Option<Pair>; 2],
    entries: BTreeMap<EntryKey, Entry>,
}

/// What is late in the next step.
#[derive(Clone, Copy, Default)]
struct Late {
    kernel: [bool; 2],
    line: [bool; 2],
    session: bool,
    /// This one is replaced. Neither the old process nor the new one hears or does anything,
    /// except that the old one sends signs of life.
    replaced: [bool; 2],
}

/// The process that takes the place of the one with this engine.
fn successor(e: &Engine, now: Instant) -> Engine {
    let form = |e: &Engine| rmp_serde::to_vec_named(e).unwrap();
    let all = form(e);
    let new: Engine = rmp_serde::from_slice(&all).unwrap();
    assert!(form(&new) == all, "something is lost");
    let new = new.takes_over(e.conf.clone(), now);
    assert_eq!(new.out, []);
    new
}

#[derive(Clone)]
struct Net {
    now: Instant,
    steps: u32,
    dt: Duration,
    late: Late,
    r: [Router; 2],
    link: bool,
    backup: bool,
    backups: bool,
    rng: Rng,
    loss: u64,
    /// Moments in which a flooded frame would have reached the host twice.
    twice: u32,
    given_up: Instant,
    /// Since the session began, the two have told each other everything, and their kernels
    /// have done what follows from it.
    contact: bool,
}

const CONF: &str = "mlag\n peer-link peer\n system-mac 02:00:00:00:00:99\n startup-delay 2\n timers 100 500\nexit\ninterface bond1\n mlag id 1\n";

pub fn conf(extra: &str) -> Config {
    let mut c = Config::default();
    for l in module_api::config::parse(&format!("{CONF}mlag\n{extra}")).iter().filter(|l| !l.line.starts_with("interface")) {
        c.configure(l).unwrap();
    }
    c
}

fn router(n: u8, restarted: bool, c: Config, now: Instant, instance: u64) -> Router {
    let mut e = Engine::new(instance, 1000 * instance, restarted, BTreeMap::new(), now);
    e.identity(Some([2, 0, 0, 0, 0, n]), now);
    e.configure(c, now);
    Router { e, n, alive: true, setup: None, next: None, hushed: false, cable: true, partner: [4; 6], up: false, age: 0, applied: None, paused: false, line: VecDeque::new(), hosts: BTreeMap::new(), old: BTreeSet::new(), pim: [None, None], entries: BTreeMap::new() }
}

impl Router {
    fn ports(&self, link: bool) -> MlagPorts {
        let held = self.setup.as_ref().is_some_and(|s| s.bonds.iter().any(|b| b.hold));
        let system = self.setup.as_ref().and_then(|s| s.system).map(|s| s.0);
        MlagPorts {
            age: self.age,
            bridge: Some(MlagBridge { name: "br0".into(), ..MlagBridge::default() }),
            peer_link: Some(MlagPort { name: "peer".into(), up: link, bridged: true, ..MlagPort::default() }),
            bonds: vec![MlagPort { name: "bond1".into(), up: self.up, bridged: true, bond: Some(MlagLacp { lacp: true, system, partner: Some(self.partner).filter(|_| self.up), enabled: !held }), ..MlagPort::default() }],
        }
    }
    fn bond(&self) -> MlagBond {
        self.setup.as_ref().map_or(MlagBond::default(), |s| s.bonds.first().cloned().unwrap_or_default())
    }
    /// Without power a router has neither a process nor anything set up.
    fn powered(&self) -> bool {
        self.alive || self.setup.is_some()
    }
    /// Serves its hosts.
    fn serves(&self) -> bool {
        self.alive && self.up
    }
}

impl Net {
    fn new(a: &str, b: &str) -> Net {
        let now = Instant::now() + Duration::from_secs(1000);
        let r = [router(1, false, conf(a), now, 11), router(2, false, conf(b), now, 12)];
        Net { now, steps: 0, dt: STEP, late: Late::default(), r, link: true, backup: true, backups: true, rng: Rng::new(5), loss: 0, twice: 0, given_up: now, contact: false }
    }

    fn act(&mut self, i: usize) {
        let now = self.now;
        while !self.r[i].e.out.is_empty() {
            for o in std::mem::take(&mut self.r[i].e.out) {
                let r = &mut self.r[i];
                match o {
                    Out::Send(m) => r.line.push_back(m),
                    Out::Close(why) => {
                        r.e.closed(&why, now);
                    }
                    Out::Setup(s) => {
                        r.hushed |= s.iter().flat_map(|s| &s.bonds).any(|b| b.quiet);
                        r.next = s.or(Some(MlagSetup::default()));
                    }
                    Out::Peer(MlagPeer::News(l)) => {
                        for n in l {
                            if let MlagNews::Host { vlan, mac, at, .. } = n {
                                r.old.remove(&(vlan, mac));
                                match at {
                                    Some(at) => r.hosts.insert((vlan, mac), at.0),
                                    None => r.hosts.remove(&(vlan, mac)),
                                };
                            }
                        }
                    }
                    Out::Peer(MlagPeer::Lost) => r.hosts.clear(),
                    Out::Peer(MlagPeer::Begin) => r.old = r.hosts.keys().copied().collect(),
                    Out::Peer(MlagPeer::Complete) => std::mem::take(&mut r.old).iter().for_each(|k| {
                        r.hosts.remove(k);
                    }),
                    Out::Own(_) | Out::Probe => {}
                    Out::Pair(v6, p) => r.pim[v6 as usize] = p,
                    Out::Entry(_, k, Some(e)) => drop(r.entries.insert(k, e)),
                    Out::Entry(_, k, None) => drop(r.entries.remove(&k)),
                }
            }
        }
        let more = self.r[i].e.fill();
        self.r[i].line.extend(more);
    }

    /// A new process takes the place of this one. PIM connects to it.
    fn replace(&mut self, i: usize) {
        let now = self.now;
        let e = &mut self.r[i].e;
        let here = e.pim_here();
        let new = successor(e, now);
        assert!(new.same_for_pim(e));
        *e = new;
        for v6 in [false, true].into_iter().filter(|v6| here[*v6 as usize]) {
            let ours = e.pim[v6 as usize].ours.clone();
            e.pim_connected(v6, now);
            ours.into_iter().for_each(|(k, x)| e.pim_entry(v6, k, Some(x)));
            e.pim_complete(v6, now);
        }
        assert!(!e.out.iter().any(|o| !matches!(o, Out::Pair(..) | Out::Entry(..))), "{:?}", e.out);
        self.act(i);
    }

    /// Everything that happens within one step.
    fn step(&mut self) {
        self.steps += 1;
        if HANDOVERS.get() != 0 && self.steps.is_multiple_of(HANDOVERS.get()) {
            (0..2).filter(|i| self.r[*i].alive).collect::<Vec<_>>().into_iter().for_each(|i| self.replace(i));
        }
        self.now += self.dt;
        let now = self.now;
        let late = std::mem::take(&mut self.late);
        self.r.iter_mut().zip(late.replaced).for_each(|(r, p)| r.paused = p);
        // The port goes down if the other end has no power.
        let link = self.link && self.r.iter().all(Router::powered);
        // The kernel does what was asked for in the last step.
        for i in 0..2 {
            let r = &mut self.r[i];
            let done = r.next.take_if(|_| !late.kernel[i]);
            if let Some(s) = done.clone() {
                r.setup = Some(s).filter(|s| !s.ask || r.setup.is_none()).or(r.setup.take());
            }
            let hold = r.bond().hold;
            // Not without power.
            r.up = r.cable && !hold && r.powered();
            r.applied = done.filter(|s| !s.ask).or(r.applied.take()).filter(|_| r.alive);
            if !r.alive || late.replaced[i] {
                continue;
            }
            let p = r.ports(link);
            r.e.ports(MlagPorts { age: r.age, ..p }, now);
            if let Some(s) = r.applied.take() {
                r.e.applied(s.generation, None, now);
            }
            self.act(i);
        }
        // A session, as soon as the two can reach each other.
        if self.r.iter().all(|r| r.alive && r.e.session.is_none()) && link && !late.session && late.replaced == [false; 2] && self.rng.range(1, 100) > self.loss {
            let h = [0, 1].map(|i| self.r[i].e.hello(Way::Session));
            if let [Some(a), Some(b)] = h {
                let ok = [self.r[0].e.accept(&b, true, now).is_ok(), self.r[1].e.accept(&a, true, now).is_ok()];
                if ok == [true, true] {
                    self.r.iter_mut().for_each(|r| r.line.clear());
                    self.r[0].e.opened(&a, b, now);
                    self.r[1].e.opened(&b, a, now);
                }
            }
        }
        for i in 0..2 {
            if late.replaced[i] {
                if self.r[i].e.session.is_some() {
                    self.r[i].line.push_back(Message::Alive);
                }
            } else {
                self.act(i);
            }
            // What the next process will read.
            if late.replaced[1 - i] && link {
                continue;
            }
            let line = if late.line[i] && link { VecDeque::new() } else { std::mem::take(&mut self.r[i].line) };
            if link && self.r[1 - i].alive {
                for m in line {
                    self.r[1 - i].e.message(Some(m), now);
                }
            }
            self.act(1 - i);
        }
        // One end has closed the connection.
        for i in 0..2 {
            if self.r[i].alive && self.r[i].e.session.is_some() && self.r[1 - i].e.session.is_none() && link && !late.replaced[i] {
                self.r[i].e.closed("closed", now);
                self.act(i);
            }
        }
        if self.backup && self.backups && late.replaced == [false; 2] {
            for i in 0..2 {
                if self.r[0].alive && self.r[1].alive {
                    if let Some(h) = self.r[1 - i].e.hello(Way::Backup) {
                        self.r[i].e.backup_heard(h, now);
                    }
                }
            }
        }
        for i in 0..2 {
            if late.replaced[i] {
                self.r[i].e = successor(&self.r[i].e, now);
            } else if self.r[i].alive {
                self.r[i].e.tick(now);
                self.act(i);
            }
            // One that waits for nothing has to say so.
            let r = &self.r[i];
            assert!(!r.alive || r.e.deadline(now).is_none_or(|d| d > now - Duration::from_secs(1)));
        }
        let session = self.r.iter().all(|r| r.alive && r.e.session.is_some());
        let done = self.r.iter().all(|r| r.next.is_none() && r.line.iter().all(|m| *m == Message::Alive) && r.e.session.as_ref().is_some_and(|s| s.synced && s.told));
        self.contact = session && (self.contact || done);
        // A frame that is flooded by one router goes out by its own bond and over the link.
        for (a, b) in [(0, 1), (1, 0)] {
            let (a, b) = (&self.r[a], &self.r[b]);
            // A kernel without anybody who looks after it is only waited for so long, and it
            // takes a moment until its new process has got to know everything.
            if a.e.verdict != Verdict::Together && !b.alive {
                self.given_up = now;
            }
            if now > self.given_up + 10 * self.dt && link && a.up && b.up && a.setup.as_ref().is_some_and(|s| !s.ask) && b.setup.as_ref().is_some_and(|s| !s.ask) && !a.bond().quiet && !b.bond().shared {
                self.twice += 1;
            }
        }
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms / 10 {
            self.step();
        }
    }

    fn kill(&mut self, i: usize) {
        self.r[i].alive = false;
        let now = self.now;
        if self.link && self.r[1 - i].alive {
            // Its kernel closes the connection.
            self.r[1 - i].e.closed("the connection was closed", now);
            self.act(1 - i);
        }
    }

    /// Start the process again. The kernel has kept what it had, unless the router was off.
    fn start(&mut self, i: usize, off: bool, extra: &str) {
        let old = &self.r[i];
        let (n, setup, cable, partner) = (old.n, old.setup.clone().filter(|_| !off), old.cable, old.partner);
        let instance = self.rng.u64() >> 40;
        self.r[i] = Router { setup, cable, partner, age: if off { 0 } else { 100 }, ..router(n, !off, conf(extra), self.now, 1 << 30 | instance) };
        if off {
            self.r[i].up = false;
        }
    }

    fn verdicts(&self) -> [Verdict; 2] {
        [self.r[0].e.verdict, self.r[1].e.verdict]
    }
    fn roles(&self) -> [Role; 2] {
        [self.r[0].e.role, self.r[1].e.role]
    }
    fn serve(&self) -> [bool; 2] {
        [self.r[0].serves(), self.r[1].serves()]
    }
}

const BACKUP: &str = " backup-address 192.0.2.1\n";
use Role::{Primary, Secondary};
use Verdict::*;

#[test]
fn both_start() {
    let mut n = Net::new(BACKUP, BACKUP);
    n.run(1000);
    assert_eq!((n.verdicts(), n.roles(), n.serve()), ([Together; 2], [Primary, Secondary], [false; 2]));
    assert_eq!(n.r[0].e.held(n.now), Some("startup-delay"));
    n.run(1500);
    assert_eq!(n.serve(), [true; 2]);
    for r in &n.r {
        let b = r.bond();
        assert!(b.shared && !b.quiet && !b.alone, "{b:?}");
        assert_eq!(r.e.conflicts(), []);
    }
    assert_eq!(n.twice, 0);
    // The priority decides, but not against a router that is the primary already.
    let mut n = Net::new(BACKUP, &format!("{BACKUP} priority 5\n"));
    n.run(3000);
    assert_eq!(n.roles(), [Secondary, Primary]);
    n.kill(1);
    n.run(3000);
    assert_eq!((n.roles()[0], n.verdicts()[0], n.serve()[0]), (Primary, Alone, true));
    n.start(1, true, &format!("{BACKUP} priority 5\n"));
    n.run(5000);
    assert_eq!((n.roles(), n.serve()), ([Primary, Secondary], [true; 2]));
    // Unless somebody asks for it.
    n.r[0].e.reelect();
    n.act(0);
    n.run(1000);
    assert_eq!((n.roles(), n.serve(), n.twice), ([Secondary, Primary], [true; 2], 0));
}

#[test]
fn bond_goes_down_on_one_side() {
    let mut n = Net::new(BACKUP, BACKUP);
    n.run(3000);
    for i in [0, 1] {
        n.r[i].cable = false;
        n.run(50);
        assert!(!n.r[1 - i].bond().shared, "the other one sends to the host what comes over the link");
        n.r[i].cable = true;
        n.run(200);
        assert_eq!((n.serve(), n.r[1 - i].bond().shared, n.r[i].bond().quiet), ([true; 2], true, false));
    }
    assert_eq!(n.twice, 0);
}

#[test]
fn peer_link_fails() {
    // With a way to tell, only one goes on.
    let mut n = Net::new(BACKUP, BACKUP);
    n.run(3000);
    n.link = false;
    n.run(100);
    assert_eq!((n.verdicts(), n.serve()), ([Apart; 2], [true, false]));
    assert_eq!(n.r[1].e.held(n.now), Some("no peer link"));
    n.run(5000);
    assert_eq!(n.serve(), [true, false]);
    n.link = true;
    n.run(1000);
    assert_eq!((n.verdicts(), n.roles(), n.serve(), n.twice), ([Together; 2], [Primary, Secondary], [true; 2], 0));
    // The one that goes on dies.
    n.link = false;
    n.run(1000);
    n.kill(0);
    n.run(1000);
    assert_eq!((n.verdicts()[1], n.roles()[1], n.serve()[1]), (Alone, Primary, true));
    // It comes back while the link is still broken, and leaves the hosts to the other one.
    n.start(0, true, BACKUP);
    n.run(5000);
    assert_eq!((n.roles(), n.serve()), ([Secondary, Primary], [false, true]));
    n.link = true;
    n.run(1000);
    assert_eq!((n.serve(), n.twice), ([true; 2], 0));

    // The link goes down because the other router has lost its power, be it the primary or not:
    // hosts keep the link that is left all the time. So they do without a way to tell.
    for (extra, i) in [(BACKUP, 0), (BACKUP, 1), ("", 0), ("", 1)] {
        let mut n = Net::new(extra, extra);
        n.backups = !extra.is_empty();
        n.run(3000);
        (n.link, n.r[i].alive, n.r[i].up) = (false, false, false);
        for _ in 0..300 {
            n.step();
            assert!(n.serve()[1 - i], "{:?}", n.verdicts());
        }
        assert_eq!((n.verdicts()[1 - i], n.roles()[1 - i]), (Alone, Primary));
    }

    // Everything fails at once, and is repaired at once: nobody has to let hosts down.
    let mut n = Net::new(BACKUP, BACKUP);
    n.loss = 95;
    n.run(5000);
    (n.link, n.backup) = (false, false);
    n.run(3000);
    assert_eq!((n.verdicts(), n.serve()), ([Alone; 2], [true; 2]));
    (n.link, n.backup) = (true, true);
    for _ in 0..200 {
        n.step();
        assert_eq!(n.serve(), [true; 2]);
    }
    assert_eq!((n.verdicts(), n.twice), ([Together; 2], 0));

    // Without, both do. When the link is back, one is the primary again.
    let mut n = Net::new("", "");
    n.backups = false;
    n.run(3000);
    n.link = false;
    for _ in 0..100 {
        n.step();
        assert_eq!(n.serve(), [true; 2]);
    }
    assert_eq!((n.verdicts(), n.roles(), n.serve()), ([Alone; 2], [Primary; 2], [true; 2]));
    n.link = true;
    n.run(1000);
    assert_eq!((n.verdicts(), n.roles(), n.serve()), ([Together; 2], [Primary, Secondary], [true; 2]));
}

#[test]
fn both_start_without_the_link() {
    let mut n = Net::new(BACKUP, BACKUP);
    n.link = false;
    n.run(5000);
    assert_eq!((n.verdicts(), n.roles(), n.serve()), ([Apart; 2], [Primary, Secondary], [true, false]));
    // Both alone, until they hear of each other.
    let mut n = Net::new(BACKUP, BACKUP);
    (n.link, n.backup) = (false, false);
    n.run(5000);
    assert_eq!(n.serve(), [true; 2]);
    n.backup = true;
    n.run(500);
    assert_eq!((n.roles(), n.serve()), ([Primary, Secondary], [true, false]));
}

#[test]
fn a_process_starts_again() {
    let mut n = Net::new(BACKUP, BACKUP);
    n.run(3000);
    for i in [0, 1] {
        let roles = n.roles();
        n.kill(i);
        n.run(300);
        n.start(i, false, BACKUP);
        let mut always = true;
        for _ in 0..300 {
            n.step();
            always &= n.serve() == [true; 2];
        }
        assert!(always, "hosts did not notice");
        assert!(!n.r[i].hushed, "the filter of the other one was closed all the time");
        assert_eq!((n.verdicts(), n.roles()), ([Together; 2], roles));
        assert_eq!(n.twice, 0);
    }
    // It needs so long that it is back at the moment when it would be given up.
    let secondary = n.roles().iter().position(|r| *r == Secondary).unwrap();
    for ms in (200..700).step_by(20) {
        n.kill(1 - secondary);
        n.run(ms);
        n.start(1 - secondary, false, BACKUP);
        // Heard over the other way first; the session takes a moment longer.
        n.loss = 100;
        let mut always = true;
        for x in 0..300 {
            if x == 20 {
                n.loss = 0;
            }
            n.step();
            always &= n.serve()[secondary];
        }
        assert!(always, "after {ms} ms the only one left has closed its bonds");
        assert_eq!(n.verdicts(), [Together; 2]);
        if n.roles()[secondary] == Primary {
            break; // Given up, and rightly.
        }
    }
    // Its process does not come back: the other router carries on, and does not send twice.
    n.kill(0);
    n.run(3000);
    assert_eq!((n.verdicts()[1], n.serve()[1], n.r[1].bond().shared, n.twice), (Alone, true, true, 0));
}

#[test]
fn ends_in_good_order() {
    for back in [true, false] {
        let mut n = Net::new(BACKUP, BACKUP);
        n.run(3000);
        let now = n.now;
        n.r[0].e.stop(back, now);
        n.act(0);
        n.r[0].alive = false;
        n.run(3000);
        assert_eq!(n.serve()[1], true);
        assert_eq!(n.r[0].up, back);
        assert_eq!((n.verdicts()[1], n.r[1].bond().shared), if back { (Together, true) } else { (Alone, false) });
        assert_eq!(n.twice, 0);
    }
    // MLAG is no longer configured.
    let mut n = Net::new(BACKUP, BACKUP);
    n.run(3000);
    let now = n.now;
    n.r[0].e.configure(Config::default(), now);
    n.act(0);
    n.run(500);
    assert_eq!((n.verdicts(), n.r[1].serves(), n.r[1].bond().shared), ([Unknown, Alone], true, false));
}

#[test]
fn conflicts() {
    for (extra, text) in [(" system-priority 5\n", "system-priority differs"), (" vxlan anycast-address 10.0.0.9\n", "anycast-address differs")] {
        let mut n = Net::new(BACKUP, &format!("{BACKUP}{extra}"));
        n.run(3000);
        assert_eq!((n.serve(), n.r[1].e.held(n.now)), ([true, false], Some("conflict")));
        for r in &n.r {
            assert!(r.e.conflicts().iter().any(|c| c.fatal && c.text.contains(text)), "{:?}", r.e.conflicts());
        }
        // It is put right while both run.
        let now = n.now;
        n.r[1].e.configure(conf(BACKUP), now);
        n.act(1);
        n.run(200);
        assert_eq!(n.serve(), [true; 2]);
        assert_eq!(n.twice, 0);
    }
    // Different hosts behind the same number.
    let mut n = Net::new(BACKUP, BACKUP);
    n.r[1].partner = [6; 6];
    n.run(3000);
    assert_eq!(n.serve(), [true; 2]);
    for r in &n.r {
        assert!(r.bond().alone && !r.bond().shared && r.e.conflicts().iter().any(|c| c.bond == Some(1) && c.text.contains("different hosts")));
    }
    // Somebody is there, but talks differently.
    let mut n = Net::new(BACKUP, BACKUP);
    (n.link, n.backup) = (true, false);
    for _ in 0..400 {
        let now = n.now;
        for i in [0, 1] {
            let h = n.r[1 - i].e.hello(Way::Discovery).map(|h| crate::wire::Hello { major: 9, ..h });
            if let Some(h) = h {
                assert!(n.r[i].e.accept(&h, true, now).is_err());
            }
        }
        n.loss = 200;
        n.step();
    }
    assert_eq!((n.verdicts(), n.serve()), ([Apart; 2], [true, false]));
}

#[test]
fn hosts_and_entries() {
    let mut n = Net::new(BACKUP, BACKUP);
    n.run(3000);
    let host = |x: u8, at| MlagNews::Host { vlan: 10, mac: [2, 9, 0, 0, 0, x], at, failed: false };
    let k = |x: u8| ("red".to_string(), "2001:db8::1".parse().unwrap(), std::net::Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, x as u16).into());
    let now = n.now;
    let e = Entry { cost: 5, forwarder: true };
    for (i, r) in n.r.iter_mut().enumerate() {
        r.e.news((0..200).map(|x| host(x, Some((MlagPlace::Bond(1), 0)))).collect(), now);
        r.e.pim_connected(true, now);
        for x in 0..200 {
            r.e.pim_entry(true, k(x), Some(Entry { cost: i as u32, ..e }));
        }
        r.e.pim_complete(true, now);
    }
    n.run(200);
    for (i, r) in n.r.iter().enumerate() {
        assert_eq!((r.hosts.len(), r.entries.len(), r.entries[&k(7)].cost), (200, 200, 1 - i as u32));
        assert!(r.pim[1].as_ref().is_some_and(|p| p.ready && p.peer) && r.pim[0].is_none());
    }
    // The process of the first starts again. It has lost some hosts, and PIM an entry.
    n.kill(0);
    n.run(100);
    n.start(0, false, BACKUP);
    let now = n.now;
    n.r[0].e.news((0..150).map(|x| host(x, Some((MlagPlace::Port, 0)))).collect(), now);
    n.run(500);
    assert_eq!((n.r[1].hosts.len(), n.r[1].entries.len()), (150, 200), "PIM is not back yet");
    assert!(n.r[1].pim[1].as_ref().unwrap().ready);
    let now = n.now;
    n.r[0].e.pim_connected(true, now);
    (0..199).for_each(|x| n.r[0].e.pim_entry(true, k(x), Some(e)));
    n.r[0].e.pim_complete(true, now);
    n.run(100);
    assert_eq!((n.r[1].entries.len(), n.r[1].entries[&k(7)].cost, n.r[0].entries.len()), (199, 5, 200));
    // PIM ends for good.
    let now = n.now;
    n.r[0].e.pim_gone(true, now);
    n.run(5000);
    assert_eq!(n.r[1].entries.len(), 199);
    n.run(6000);
    assert!(n.r[1].entries.is_empty() && !n.r[1].pim[1].as_ref().unwrap().ready);
    // Without the link everybody forwards to his own hosts.
    n.link = false;
    n.run(1000);
    assert!(n.r[1].hosts.is_empty() && n.r[1].pim[1].as_ref().is_some_and(|p| p.peer && !p.ready && p.role == Secondary));
    assert!(n.r[0].entries.is_empty());
}

/// Processes are replaced all the time, and nobody notices.
#[test]
fn processes_come_and_go() {
    HANDOVERS.set(1);
    both_start();
    bond_goes_down_on_one_side();
    peer_link_fails();
    both_start_without_the_link();
    a_process_starts_again();
    ends_in_good_order();
    conflicts();
    // This is much more to write.
    HANDOVERS.set(10);
    hosts_and_entries();
}

/// One of two that work together, with hosts and PIM.
pub fn busy(extra: &str) -> (Engine, Instant) {
    let mut n = Net::new(extra, extra);
    n.run(3000);
    let k = ("red".to_string(), "192.0.2.7".parse().unwrap(), "239.1.1.1".parse().unwrap());
    for i in 0..2 {
        let (now, e) = (n.now, &mut n.r[i].e);
        let ip = "192.0.2.7".parse().unwrap();
        e.news(vec![MlagNews::Host { vlan: 10, mac: [2, 9, 0, 0, 0, i as u8], at: Some((MlagPlace::Bond(1), 3)), failed: false }, MlagNews::Neighbor { vlan: 10, ip, mac: [2, 9, 0, 0, 0, 1], router: false, fresh: true }], now);
        e.pim_connected(false, now);
        e.pim_entry(false, k.clone(), Some(Entry { cost: 5, forwarder: i == 0 }));
        e.pim_complete(false, now);
    }
    n.run(100);
    let now = n.now;
    for i in 0..2 {
        n.r[i].e.pim_gone(false, now);
        n.act(i);
    }
    // Something that is still to be said.
    n.r[0].e.news(vec![MlagNews::Ask { vlan: 10, ip: "192.0.2.8".parse().unwrap() }], now);
    (n.r[0].e.clone(), now)
}

/// Whatever happens: hosts get nothing twice, and in the end they are served.
#[test]
fn at_random() {
    for seed in 0..60 {
        let mut n = Net::new(BACKUP, BACKUP);
        n.rng = Rng::new(seed);
        n.loss = 20;
        n.run(3000);
        for _ in 0..30 {
            match n.rng.range(0, 8) {
                8 => {
                    let i = n.rng.range(0, 1) as usize;
                    n.late.replaced[i] = n.r[i].alive;
                }
                0 => n.link = !n.link,
                1 | 2 => {
                    let i = n.rng.range(0, 1) as usize;
                    n.r[i].cable = !n.r[i].cable;
                }
                x @ 3..=5 => {
                    let i = n.rng.range(0, 1) as usize;
                    if n.r[i].alive {
                        n.kill(i);
                        if x == 5 {
                            // The whole router.
                            (n.r[i].up, n.r[i].setup) = (false, None);
                        }
                    } else {
                        let off = n.r[i].setup.is_none();
                        n.start(i, off, BACKUP);
                    }
                }
                _ => {}
            }
            let ms = n.rng.range(1, 300) * 10;
            n.run(ms);
        }
        (n.link, n.loss) = (true, 0);
        for i in [0, 1] {
            n.r[i].cable = true;
            if !n.r[i].alive {
                n.start(i, true, BACKUP);
            }
        }
        n.run(6000);
        assert_eq!((n.verdicts(), n.serve()), ([Together; 2], [true; 2]), "seed {seed}");
        let mut roles = n.roles();
        roles.sort_by_key(|r| *r == Secondary);
        assert_eq!(roles, [Primary, Secondary], "seed {seed}");
        assert!(n.r.iter().all(|r| r.bond().shared && !r.bond().quiet), "seed {seed}");
        assert_eq!(n.twice, 0, "seed {seed}");
    }
}
