//! Sessions that follow the state of BFD.

use super::*;
use bfd_api::mock::MockBfd;
use bfd_api::{Bfd, BfdEvent, SessionState};

struct Bed {
    n: Net,
    bfd: MockBfd,
    events: Arc<Mutex<Vec<BfdEvent>>>,
}

impl Bed {
    fn new(more: &str) -> Bed {
        let bfd = MockBfd::new();
        let events: Arc<Mutex<Vec<BfdEvent>>> = Default::default();
        let (client, sink) = (bfd.clone(), events.clone());
        let (mut e, h) = Engine::with(&spawner(), move |_| (None, Some(client.connect("bgp", Box::new(move |ev| sink.lock().unwrap().push(ev))).unwrap())));
        assert!(e.configure(&conf(&[11, 12], more)).unwrap().is_empty());
        let (client, sink) = (bfd.clone(), events.clone());
        let services = move |e: &mut Engine, _: &Sender<Event>| {
            let sink = sink.clone();
            e.handle(Event::BfdService(Some(client.connect("bgp", Box::new(move |ev| sink.lock().unwrap().push(ev))).unwrap())));
        };
        let n = Net { services: Some(Box::new(services)), ..Net::of(e, h) };
        let mut b = Bed { n, bfd, events };
        b.pump();
        b
    }
    fn pump(&mut self) {
        let ev = std::mem::take(&mut *self.events.lock().unwrap());
        for e in ev {
            self.n.e.handle(Event::Bfd(e));
        }
        self.n.run();
    }
    fn set(&mut self, n: u8, s: SessionState) {
        self.bfd.set(ip(n), s);
        self.pump();
    }
    fn watched(&self) -> Vec<IpAddr> {
        self.bfd.sessions().iter().map(|s| s.0.peer).collect()
    }
}

#[test]
fn failure_resets_the_session() {
    let mut b = Bed::new(" neighbor 10.0.0.11 bfd 4 200 100\n");
    assert!(b.watched().is_empty(), "not before the session is up");
    b.n.up(11);
    b.n.up(12);
    b.pump();
    assert_eq!(b.watched(), [ip(11)]);
    let p = b.bfd.sessions()[0].1.clone();
    assert_eq!((p.detect_mult, p.min_rx_ms, p.min_tx_ms), (Some(4), Some(200), Some(100)));
    assert!(b.n.sims[&11].closed.is_none(), "BFD not up yet does no harm");
    b.set(11, SessionState::Up);
    b.n.send(11, "10.1.0.0/16", "");
    assert_ne!(b.n.adv(12, "10.1.0.0/16"), "-");
    b.set(11, SessionState::Down);
    let c = b.n.sims[&11].closed.clone().unwrap();
    assert_eq!((c.code, c.sub), (6, 10));
    assert_eq!(b.n.adv(12, "10.1.0.0/16"), "-");
    // Turning BFD off ends the BFD session as well.
    b.n.up(11);
    b.pump();
    b.n.conf("router bgp 65000\n no neighbor 10.0.0.11 bfd");
    assert!(b.watched().is_empty());
    b.n.finish();
}

#[test]
fn dynamic_neighbours_fail_as_well() {
    let mut b = Bed::new(" neighbor D peer-group\n neighbor D remote-as external\n neighbor D bfd\n bgp listen range 10.0.0.16/28 peer-group D\n");
    let (reply, _rx) = tokio::sync::oneshot::channel();
    b.n.e.handle(Event::Dynamic { inst: None, addr: ip(17), reply });
    b.n.up_with(17, |o| o.asn = 65017);
    b.pump();
    b.set(17, SessionState::Up);
    b.set(17, SessionState::Down);
    let c = b.n.sims[&17].closed.clone().unwrap();
    assert_eq!((c.code, c.sub), (6, 10));
    assert_eq!(b.n.e.live_peers().count(), 2);
    assert!(b.watched().is_empty());
    b.n.finish();
}

#[test]
fn administrative_down_is_no_failure() {
    let mut b = Bed::new(" neighbor 10.0.0.11 bfd\n");
    b.n.up(11);
    b.set(11, SessionState::Up);
    b.set(11, SessionState::AdminDown);
    assert!(b.n.sims[&11].closed.is_none());
    b.n.finish();
}

#[test]
fn strict_mode_waits_for_bfd() {
    let mut b = Bed::new(" neighbor 10.0.0.11 bfd strict\n");
    assert_eq!(b.n.started.len(), 1, "only the neighbour without BFD");
    assert_eq!(b.watched(), [ip(11)]);
    b.set(11, SessionState::Up);
    assert_eq!(b.n.started.len(), 2);
    b.n.up(11);
    b.pump();
    b.set(11, SessionState::Down);
    assert!(b.n.sims[&11].closed.is_some());
    b.n.finish();
}

/// The process of BFD is replaced, or that of BGP: sessions stay as they are. If one failed in
/// between, that counts, although the first event only says that it is down.
#[test]
fn another_process() {
    let mut b = Bed::new(" neighbor 10.0.0.11 bfd\n neighbor 10.0.0.12 bfd strict\n");
    b.set(12, SessionState::Up);
    b.n.up(11);
    b.n.up(12);
    b.set(11, SessionState::Up);
    b.n.hand_over();
    b.pump();
    let again = |b: &mut Bed, bfd: MockBfd| {
        let sink = b.events.clone();
        let c = bfd.connect("bgp", Box::new(move |ev| sink.lock().unwrap().push(ev))).unwrap();
        b.n.e.handle(Event::BfdService(Some(c)));
        b.bfd = bfd;
    };
    // The old one still has them: the new client hears how it is.
    let bfd = b.bfd.clone();
    again(&mut b, bfd);
    b.pump();
    assert!([11, 12].iter().all(|x| b.n.sims[x].closed.is_none() && b.n.started.contains_key(&b.n.sims[x].id)));
    assert_eq!(b.watched(), [ip(11), ip(12)]);
    // Nobody knows them there.
    again(&mut b, MockBfd::new());
    b.bfd.set(ip(12), SessionState::Up);
    b.pump();
    assert!([11, 12].iter().all(|x| b.n.sims[x].closed.is_some()));
}
