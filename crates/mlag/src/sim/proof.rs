//! Proofs about two routers with a common host, by going through all cases.
//!
//! # What frames do
//!
//! [`frames`] is about a frame that is flooded, under the rules that zebra gives the kernel. For
//! the bonds of two routers *a* and *b*, with *up*, and *quiet* and *shared* as in
//! [`MlagBond`], there are finitely many cases, and it goes through all of them:
//!
//! 1. A frame from behind *a* comes to the host up(a)∧¬quiet(a) + up(b)∧¬shared(b) times. So
//!    none comes twice if, for both directions,
//!    **S: ¬(up(a) ∧ ¬quiet(a) ∧ up(b) ∧ ¬shared(b))**.
//! 2. In the settled state (nobody is quiet, shared(x) = up(the other one)) all get every
//!    frame exactly once, and nobody gets back what it has sent, whichever bonds are up as long
//!    as one is.
//!
//! # What the routers do
//!
//! The rest is about who says that a bond is quiet or shared, and when: the real [`Engine`],
//! twice, in [`Net`]. Time goes in steps, as long as the interval between signs of life. In
//! each step at most one thing happens ([`Event`]): something breaks or is repaired, a process
//! or a router ends or starts, another process takes the place of one that goes on until then,
//! or the kernel, a message or the session is late, any number of times in a row.
//!
//! What a pair does next depends only on its [`state`]: ages matter up to a limit, and counters
//! only in comparison to each other. So there are finitely many, and [`explore`] goes on until
//! it finds no new one. What is true for all of them is true after any sequence of events,
//! however long, by induction over its length. For this model that is a proof, not a sample.
//!
//! * *Never twice*: S holds whenever the two are in contact ([`Net::contact`]), whatever happens.
//!   Without contact it cannot always: two routers that serve hosts and know nothing of each
//!   other do not know what the other one sends.
//! * *In the end*: from any state, once everything is repaired, the settled one is reached
//!   within [`SETTLED`] steps, and stays.
//! * *One failure*: if only one thing is broken at a time (messages that are late by the hold
//!   time are one, too), the host has a link to a router in
//!   every step, and S holds in every step, with contact or without, except before a router
//!   that has just been switched on has told its kernel anything.
//!
//! [`links`], [`processes`] and [`routers`] prove the first two for some of the events, and
//! [`upgrades`] and [`everything`] for all but the late ones or but [`Event::Replace`]. These and
//! [`same_state_same_future`] take a minute, so they are only run after this crate has been
//! changed (tools/ci.sh does so):
//!
//!   cargo test --release -p mlag --lib proof -- --ignored
//!
//! Not in the model, and so not proven: that the kernel does what it is asked for (that is what
//! crates/frr/tests/mlag.rs looks at), more than one bond, different configurations, and the end of
//! a program in good order (the tests in sim.rs).

use super::*;
use crate::engine::state::flags;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};

/// One step. The hold time is five of them.
const DT: Duration = Duration::from_millis(100);
/// Nothing is compared to an age above: the longest time is twice the hold time.
const OLD: u128 = 12;
const SETTLED: u32 = 40;
const CONFIG: &str = " backup-address 192.0.2.1\n startup-delay 0\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Nothing,
    /// The peer link, or the way to the backup addresses, breaks or is repaired.
    Link,
    Backup,
    /// Between a router and the host.
    Cable(usize),
    /// The process ends, while the kernel goes on, or starts again.
    Process(usize),
    /// The router loses its power, or gets it back.
    Power(usize),
    LateKernel(usize),
    LateLine(usize),
    LateSession,
    /// Another process takes the place of this one, which costs a step. See [`Late`].
    Replace(usize),
}
use Event::*;

const ALL: [Event; 14] = [Nothing, Link, Backup, Cable(0), Cable(1), Process(0), Process(1), Power(0), Power(1), LateKernel(0), LateKernel(1), LateLine(0), LateLine(1), LateSession];

const LINKS: &[Event] = &[Nothing, Link, Backup, Cable(0), Cable(1), LateKernel(0), LateKernel(1), LateLine(0), LateLine(1), LateSession];
const PROCESSES: &[Event] = &[Nothing, Process(0), Process(1), Replace(0), Replace(1), Cable(0), Cable(1)];
/// All but what is late, as that may last as long as somebody likes.
const UPGRADES: &[Event] = &[Nothing, Link, Backup, Cable(0), Cable(1), Process(0), Process(1), Power(0), Power(1), Replace(0), Replace(1)];
/// Some of everything.
const MIXED: &[Event] = &[Nothing, Link, Cable(0), Process(0), Process(1), Power(0), Replace(0)];
const ROUTERS: &[Event] = &[Nothing, Power(0), Power(1), Link, Backup];

/// The next state, or none if this cannot happen now.
fn after(n: &Net, e: Event) -> Option<Net> {
    let mut n = n.clone();
    match e {
        Nothing => {}
        Link => n.link = !n.link,
        Backup => n.backup = !n.backup,
        Cable(i) => n.r[i].cable = !n.r[i].cable,
        Process(i) if !n.r[i].powered() => return None,
        Process(i) if n.r[i].alive => n.kill(i),
        Process(i) => n.start(i, false, CONFIG),
        Power(i) if n.r[i].alive => {
            // Without a word to the other one, whose port goes down.
            (n.r[i].alive, n.r[i].up, n.r[i].setup, n.r[i].next) = (false, false, None, None);
        }
        Power(i) if !n.r[i].powered() => n.start(i, true, CONFIG),
        Power(_) => return None,
        LateKernel(i) if n.r[i].next.is_some() => n.late.kernel[i] = true,
        LateLine(i) if !n.r[i].line.is_empty() || n.r[i].e.session.is_some() => n.late.line[i] = true,
        LateSession if n.r.iter().all(|r| r.e.session.is_none()) => n.late.session = true,
        // Once in a row: that takes far less than the hold time.
        Replace(i) if n.r[i].alive && !n.r[i].paused => n.late.replaced[i] = true,
        Replace(_) => return None,
        LateKernel(_) | LateLine(_) | LateSession => return None,
    }
    n.step();
    Some(n)
}

/// All that the future depends on, as a number of 128 bits.
fn state(n: &Net, hashers: &[RandomState; 2]) -> u128 {
    let mut h = hashers.each_ref().map(|h| h.build_hasher());
    h.iter_mut().for_each(|h| write(n, h));
    (h[0].finish() as u128) << 64 | h[1].finish() as u128
}

fn write(n: &Net, h: &mut impl Hasher) {
    let age = |t: Instant| (n.now.saturating_duration_since(t).as_nanos() / DT.as_nanos()).min(OLD);
    (n.link, n.backup, n.contact).hash(h);
    for (i, r) in n.r.iter().enumerate() {
        (r.alive, r.cable, r.up, r.paused).hash(h);
        r.setup.as_ref().map(|s| (s.ask, s.system, s.bonds.iter().map(flags).collect::<Vec<_>>())).hash(h);
        r.next.is_some().hash(h);
        if let Some(s) = &r.next {
            r.e.state_of(s, h);
        }
        r.applied.is_some().hash(h);
        if let Some(s) = &r.applied {
            r.e.state_of(s, h);
        }
        if r.alive {
            r.e.state(&n.r[1 - i].e, &r.line, age, h);
        }
    }
}

fn settled(n: &Net) -> bool {
    let mut roles = n.roles();
    roles.sort_by_key(|r| *r == Secondary);
    n.contact && n.verdicts() == [Together; 2] && n.serve() == [true; 2] && roles == [Primary, Secondary] && n.r.iter().all(|r| r.bond().shared && !r.bond().quiet && !r.bond().alone)
}

/// Condition S is violated.
fn twice(n: &Net) -> bool {
    n.link && [(0, 1), (1, 0)].iter().any(|(a, b)| n.r[*a].up && !n.r[*a].bond().quiet && n.r[*b].up && !n.r[*b].bond().shared)
}

fn begin() -> Net {
    let mut n = Net::new(CONFIG, CONFIG);
    n.dt = DT;
    for _ in 0..200 {
        n.step();
    }
    assert!(settled(&n));
    n
}

/// All states that can be reached. `events`: what may happen in one; `each` gets every step.
fn explore(events: impl Fn(&Net) -> Vec<Event>, each: impl Fn(&Net, Event, &Net) -> Result<(), &'static str>) -> Vec<Net> {
    let hashers = [RandomState::new(), RandomState::new()];
    let start = begin();
    let mut seen = HashSet::from([state(&start, &hashers)]);
    let mut all = vec![start];
    // How it came to each.
    let mut from = vec![(0, Nothing)];
    let mut i = 0;
    while i < all.len() {
        for e in events(&all[i]) {
            let Some(n) = after(&all[i], e) else { continue };
            if let Err(why) = each(&all[i], e, &n) {
                let (mut path, mut j) = (vec![e], i);
                while j > 0 {
                    path.push(from[j].1);
                    j = from[j].0;
                }
                path.reverse();
                panic!("{why} after {path:?}\n{}\n{}", describe(&all[i]), describe(&n));
            }
            if seen.insert(state(&n, &hashers)) {
                all.push(n);
                from.push((i, e));
            }
        }
        i += 1;
    }
    all
}

fn describe(n: &Net) -> String {
    let r = n.r.each_ref().map(|r| (r.alive, r.cable, r.up, r.bond(), r.e.held(n.now)));
    format!("link {}, backup {}, {:?}, {:?}\n{:?}\n{:?}", n.link, n.backup, n.verdicts(), n.roles(), r[0], r[1])
}

/// Never twice, and settled in the end, whatever of these happens in whatever order.
fn prove(events: &[Event]) {
    let all = explore(|_| events.to_vec(), |_, _, n| if n.contact && twice(n) { Err("twice") } else { Ok(()) });
    // How many steps it takes, for states in which everything is repaired.
    let hashers = [RandomState::new(), RandomState::new()];
    let mut left: HashMap<u128, u32> = HashMap::new();
    for n in &all {
        let mut n = n.clone();
        // Another process that takes over at any time is in the same state, and so has the same
        // future.
        let before = state(&n, &hashers);
        n.r.iter_mut().filter(|r| r.alive).for_each(|r| r.e = successor(&r.e, n.now));
        assert_eq!(state(&n, &hashers), before);
        (n.link, n.backup) = (true, true);
        for i in 0..2 {
            n.r[i].cable = true;
            if !n.r[i].alive {
                let off = !n.r[i].powered();
                n.start(i, off, CONFIG);
            }
        }
        let mut path = vec![];
        let mut known = HashSet::new();
        let mut rest = loop {
            let s = state(&n, &hashers);
            if let Some(l) = left.get(&s) {
                break *l;
            }
            if !known.insert(s) {
                // It goes round in circles from here on.
                assert!(settled(&n), "never settled:\n{}", describe(&n));
                break 0;
            }
            path.push((s, settled(&n)));
            n.step();
        };
        for (s, settled) in path.into_iter().rev() {
            // Not settled now, or later.
            rest = if settled && rest == 0 { 0 } else { rest + 1 };
            assert!(rest <= SETTLED, "it takes too long");
            left.insert(s, rest);
        }
    }
    eprintln!("{} states; settled again after at most {} steps", all.len(), left.values().max().unwrap());
}

#[test]
fn links() {
    prove(LINKS);
}
#[test]
fn processes() {
    prove(PROCESSES);
}
#[test]
fn routers() {
    prove(ROUTERS);
}
#[test]
#[ignore = "takes a minute; see above"]
fn upgrades() {
    prove(UPGRADES);
}
#[test]
#[ignore = "takes a minute; see above"]
fn everything() {
    prove(&ALL);
}

/// What all of this relies on: two pairs in the same [`state`], reached in different ways, are
/// in the same state after whatever comes next.
#[test]
#[ignore = "takes a minute; see above"]
fn same_state_same_future() {
    for events in [LINKS, PROCESSES, ROUTERS, MIXED] {
        let hashers = [RandomState::new(), RandomState::new()];
        let next = |n: &Net| events.iter().map(|e| after(n, *e).map(|n| state(&n, &hashers))).collect::<Vec<_>>();
        let known = std::cell::RefCell::new(HashMap::new());
        explore(|_| events.to_vec(), |_, _, n| {
            let next = next(n);
            if *known.borrow_mut().entry(state(n, &hashers)).or_insert_with(|| next.clone()) == next { Ok(()) } else { Err("another future") }
        });
    }
}

#[test]
fn one_failure() {
    let broken = |n: &Net| !n.link || !n.backup || n.r.iter().any(|r| !r.alive || !r.cable);
    let events = |n: &Net| {
        // Silence for the hold time would be another failure.
        let late: &[Event] = if n.r.iter().all(|r| !r.alive || r.e.silence(n.now) < 3 * DT) { &[LateKernel(0), LateKernel(1), LateLine(0), LateLine(1), LateSession, Replace(0), Replace(1)] } else { &[] };
        let next: Vec<Event> = if broken(n) {
            // Only its repair.
            let r = |i: usize| if !n.r[i].cable { Some(Cable(i)) } else if n.r[i].alive { None } else if !n.r[i].powered() { Some(Power(i)) } else { Some(Process(i)) };
            [(!n.link).then_some(Link), (!n.backup).then_some(Backup), r(0), r(1)].into_iter().flatten().collect()
        } else if settled(n) {
            vec![Link, Backup, Cable(0), Cable(1), Process(0), Process(1), Power(0), Power(1)]
        } else {
            vec![]
        };
        [Nothing].iter().chain(late).copied().chain(next).collect()
    };
    let all = explore(events, |_, _, n| {
        let told = n.r.iter().all(|r| r.setup.as_ref().is_some_and(|s| !s.ask));
        if !n.r.iter().any(|r| r.up) {
            Err("no link")
        } else if told && twice(n) {
            Err("twice")
        } else {
            Ok(())
        }
    });
    eprintln!("{} states", all.len());
}

/// Where a frame comes from, and who gets it how often: the host, and one behind each router.
#[derive(Clone, Copy, PartialEq)]
enum Port {
    Bond,
    Own,
    Peer,
}
#[derive(Clone, Copy)]
struct Bridge {
    up: bool,
    quiet: bool,
    shared: bool,
}

/// Bridge `i` sends a frame from one port to all others, except for those that the filter
/// (`Mlag::filter` in zebra) closes.
fn flood(b: &[Bridge; 2], i: usize, from: Port, got: &mut [u32; 3]) {
    if from != Port::Bond && b[i].up && !(if from == Port::Peer { b[i].shared } else { b[i].quiet }) {
        got[0] += 1;
    }
    if from != Port::Own {
        got[1 + i] += 1;
    }
    if from != Port::Peer {
        flood(b, 1 - i, Port::Peer, got);
    }
}

#[test]
fn frames() {
    for x in 0..64u32 {
        let bit = |n: u32| x >> n & 1 == 1;
        let b = [0, 3].map(|n| Bridge { up: bit(n), quiet: bit(n + 1), shared: bit(n + 2) });
        let settled = (0..2).all(|i| !b[i].quiet && b[i].shared == b[1 - i].up);
        for i in 0..2 {
            let (a, o) = (b[i], b[1 - i]);
            let mut got = [0; 3];
            flood(&b, i, Port::Own, &mut got);
            assert_eq!(got[0], (a.up && !a.quiet) as u32 + (o.up && !o.shared) as u32);
            assert_eq!((got[1 + i], got[2 - i]), (0, 1));
            if settled && (a.up || o.up) {
                assert_eq!(got[0], 1);
            }
            if a.up {
                let mut got = [0; 3];
                flood(&b, i, Port::Bond, &mut got);
                assert_eq!(got[1..], [1, 1]);
                if settled {
                    assert_eq!(got[0], 0, "it gets its own frame back");
                }
            }
        }
    }
}
