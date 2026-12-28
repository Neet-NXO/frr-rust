//! The contract between a routing protocol and BFD.
//!
//! A protocol asks for a session to each neighbor it wants watched and is told
//! when the session's state changes. Sessions are shared: two protocols that
//! ask for the same [`SessionKey`] get one session on the wire.
//!
//! ```ignore
//! // `bfd` is an Arc<dyn Bfd>, handed to the protocol when it starts.
//! let c = bfd.connect("ospf", Box::new(move |ev| tx.send(ev).unwrap()));
//! let key = SessionKey::single_hop(neighbor, ifindex, vrf).local(our_address);
//! c.register(key.clone(), SessionParams::default().profile("fast"))?;
//! // -> BfdEvent { key, state: SessionState::Down, .. }   the current state, at once
//! // -> BfdEvent { key, state: SessionState::Up, .. }
//! c.deregister(&key)?;
//! ```
//!
//! What to do with an event:
//!
//! * [`BfdEvent::failed`] is true: the path to the neighbor broke. Tear the
//!   adjacency down.
//! * `Down` without a preceding `Up` only means that the neighbor does not run
//!   BFD (yet). Do not tear anything down; keep the adjacency from coming up
//!   only if "strict" mode is configured.
//! * `AdminDown` means that one side's administrator disabled the session. It
//!   says nothing about the path (RFC 5882, 3.2): ignore it, unless strict.
//!
//! Protocols can be tested with [`mock::MockBfd`].

pub mod ipc;

use serde::{Deserialize, Serialize};
use rib_api::VrfId;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Identifies a session. Equal keys mean the same session.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    pub peer: IpAddr,
    /// Source address of our packets. `None`: the kernel chooses. Required for
    /// multihop and for IPv6.
    pub local: Option<IpAddr>,
    /// Outgoing interface, 0 for any. Required for link-local peers. Always 0
    /// for multihop.
    pub ifindex: u32,
    pub vrf: VrfId,
    pub multihop: bool,
}

impl SessionKey {
    /// For a neighbor on a connected network (UDP port 3784).
    pub fn single_hop(peer: IpAddr, ifindex: u32, vrf: VrfId) -> SessionKey {
        SessionKey {
            peer,
            local: None,
            ifindex,
            vrf,
            multihop: false,
        }
    }
    /// For a neighbor that may be routers away (UDP port 4784).
    pub fn multihop(peer: IpAddr, local: IpAddr, vrf: VrfId) -> SessionKey {
        SessionKey {
            peer,
            local: Some(local),
            ifindex: 0,
            vrf,
            multihop: true,
        }
    }
    pub fn local(mut self, a: IpAddr) -> SessionKey {
        self.local = Some(a);
        self
    }
}

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.peer)?;
        if self.multihop {
            f.write_str(" multihop")?;
        }
        if let Some(l) = self.local {
            write!(f, " local-address {l}")?;
        }
        if self.ifindex != 0 {
            write!(f, " ifindex {}", self.ifindex)?;
        }
        if self.vrf != VrfId::DEFAULT {
            write!(f, " vrf {}", self.vrf.0)?;
        }
        Ok(())
    }
}

/// The last state of each session and since when it is so, for the show commands of a client.
#[derive(Default, Debug)]
pub struct States(BTreeMap<SessionKey, (SessionState, Instant)>);

impl States {
    pub fn event(&mut self, ev: &BfdEvent) {
        match self.0.get(&ev.key) {
            Some(x) if x.0 == ev.state => {}
            _ => drop(self.0.insert(ev.key, (ev.state, Instant::now()))),
        }
    }
    pub fn remove(&mut self, k: &SessionKey) {
        self.0.remove(k);
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    pub fn info(&self, k: &SessionKey, p: &SessionParams) -> SessionInfo {
        SessionInfo { multihop: k.multihop, params: p.clone(), state: self.0.get(k).map(|x| (x.0, x.1.elapsed())) }
    }
}

/// What a client says about one of its sessions.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub multihop: bool,
    pub params: SessionParams,
    /// `None`: BFD has not said anything.
    pub state: Option<(SessionState, Duration)>,
}

impl SessionInfo {
    fn parts(&self) -> (&'static str, [u32; 3], &'static str, String) {
        let kind = if self.multihop { "multi hop" } else { "single hop" };
        let p = &self.params;
        let state = match self.state.map(|s| s.0) {
            None => "Unknown",
            Some(SessionState::Up) => "Up",
            Some(SessionState::AdminDown) => "Admin Down",
            Some(SessionState::Down | SessionState::Init) => "Down",
        };
        let s = self.state.map_or(0, |s| s.1.as_secs());
        let ago = format!("{}:{:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
        (kind, [p.detect_mult.unwrap_or(3).into(), p.min_rx_ms.unwrap_or(300), p.min_tx_ms.unwrap_or(300)], state, ago)
    }

    /// As FRR shows it.
    pub fn text(&self) -> String {
        let (kind, [mult, rx, tx], state, ago) = self.parts();
        let profile = self.params.profile.as_ref().map_or(String::new(), |p| format!("  Profile: {p}\n"));
        format!("  BFD: Type: {kind}\n  Detect Multiplier: {mult}, Min Rx interval: {rx}, Min Tx interval: {tx}\n{profile}  Status: {state}, Last update: {ago}\n")
    }

    /// FRR has it as `peerBfdInfo`.
    pub fn json(&self) -> serde_json::Value {
        let (kind, [mult, rx, tx], state, ago) = self.parts();
        let mut j = serde_json::json!({ "type": kind, "detectMultiplier": mult, "rxMinInterval": rx, "txMinInterval": tx });
        if let Some(p) = &self.params.profile {
            j["profile"] = p.as_str().into();
        }
        j["status"] = state.into();
        j["lastUpdate"] = ago.into();
        j
    }
}

/// What a protocol wants from the session. `None` leaves the choice to the
/// profile, or else to the defaults: 300 ms, 300 ms, 3 packets.
///
/// If the operator configured the same session under `bfd`, that wins. If
/// several protocols disagree, the fastest intervals and the lowest TTL are used.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionParams {
    /// Name of a profile in the `bfd` configuration. It need not exist yet.
    pub profile: Option<String>,
    pub min_tx_ms: Option<u32>,
    pub min_rx_ms: Option<u32>,
    pub detect_mult: Option<u8>,
    /// Multihop: lowest acceptable TTL of received packets, 1..=254. For a
    /// neighbor up to N hops away this is 255 - N.
    pub min_ttl: Option<u8>,
    /// Our BFD survives a restart of the control plane (the C bit).
    pub control_plane_independent: bool,
}

impl SessionParams {
    pub fn profile(mut self, name: &str) -> SessionParams {
        self.profile = Some(name.into());
        self
    }
    pub fn intervals(mut self, detect_mult: u8, min_rx_ms: u32, min_tx_ms: u32) -> SessionParams {
        self.detect_mult = Some(detect_mult);
        self.min_rx_ms = Some(min_rx_ms);
        self.min_tx_ms = Some(min_tx_ms);
        self
    }
    pub fn min_ttl(mut self, ttl: u8) -> SessionParams {
        self.min_ttl = Some(ttl);
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SessionState {
    /// Disabled by the administrator, here or at the neighbor.
    AdminDown = 0,
    Down = 1,
    Init = 2,
    Up = 3,
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionState::AdminDown => "admin-down",
            SessionState::Down => "down",
            SessionState::Init => "init",
            SessionState::Up => "up",
        })
    }
}

/// Why a session last went down (RFC 5880, 4.1).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Diag {
    #[default]
    None = 0,
    /// Nothing heard from the neighbor for the detection time.
    ControlExpired = 1,
    EchoFailed = 2,
    /// The neighbor said that its side is down.
    NeighborDown = 3,
    ForwardingReset = 4,
    PathDown = 5,
    ConcatenatedPathDown = 6,
    AdminDown = 7,
    ReverseConcatenatedPathDown = 8,
}

impl Diag {
    pub fn from_wire(v: u8) -> Diag {
        use Diag::*;
        [
            None,
            ControlExpired,
            EchoFailed,
            NeighborDown,
            ForwardingReset,
            PathDown,
            ConcatenatedPathDown,
            AdminDown,
            ReverseConcatenatedPathDown,
        ]
        .get(v as usize)
        .copied()
        .unwrap_or(None)
    }
}

impl fmt::Display for Diag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Diag::None => "ok",
            Diag::ControlExpired => "control detection time expired",
            Diag::EchoFailed => "echo function failed",
            Diag::NeighborDown => "neighbor signaled session down",
            Diag::ForwardingReset => "forwarding plane reset",
            Diag::PathDown => "path down",
            Diag::ConcatenatedPathDown => "concatenated path down",
            Diag::AdminDown => "administratively down",
            Diag::ReverseConcatenatedPathDown => "reverse concatenated path down",
        })
    }
}

/// Sent once after `register` with the current state, then at every change
/// between `Up`, `Down` and `AdminDown`. `Init` is reported as `Down`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct BfdEvent {
    pub key: SessionKey,
    pub state: SessionState,
    /// The state before. Equal to `state` in the first event.
    pub previous: SessionState,
    pub diag: Diag,
    /// The neighbor's BFD does not depend on its control plane (its C bit). If
    /// so, a failure during graceful restart is a real one.
    pub remote_control_plane_independent: bool,
}

impl BfdEvent {
    /// The path to the neighbor worked and no longer does.
    pub fn failed(&self) -> bool {
        self.state == SessionState::Down && self.previous == SessionState::Up
    }
}

/// Runs on the BFD thread: it must hand the event over and return at once, and
/// must not call [`BfdClient`] methods.
pub type EventSink = Box<dyn FnMut(BfdEvent) + Send>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BfdClosed;

impl fmt::Display for BfdClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BFD has shut down")
    }
}
impl std::error::Error for BfdClosed {}

/// The BFD service.
pub trait Bfd: Send + Sync {
    /// `name` appears in `show bfd peers`.
    fn connect(&self, name: &str, sink: EventSink) -> Result<Box<dyn BfdClient>, BfdClosed>;
}

/// A protocol's connection to BFD. Dropping it deregisters all its sessions.
pub trait BfdClient: Send + Sync {
    /// Ask for a session, or change the parameters of one asked for before. The
    /// interface and VRF need not exist yet: until they do, the session is down.
    fn register(&self, key: SessionKey, params: SessionParams) -> Result<(), BfdClosed>;
    /// No more events follow. The session ends when nobody wants it.
    fn deregister(&self, key: &SessionKey) -> Result<(), BfdClosed>;
}

/// A BFD service for tests: the test decides what happens to the sessions.
pub mod mock {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Inner {
        next: u64,
        sinks: BTreeMap<u64, EventSink>,
        sessions: BTreeMap<(u64, SessionKey), (SessionParams, SessionState)>,
    }

    #[derive(Clone, Default)]
    pub struct MockBfd(Arc<Mutex<Inner>>);

    impl MockBfd {
        pub fn new() -> MockBfd {
            MockBfd::default()
        }
        /// Sessions asked for, by any client.
        pub fn sessions(&self) -> Vec<(SessionKey, SessionParams)> {
            self.0
                .lock()
                .unwrap()
                .sessions
                .iter()
                .map(|((_, k), (p, _))| (*k, p.clone()))
                .collect()
        }
        /// Change the state of every session to `peer` and tell the clients.
        pub fn set(&self, peer: IpAddr, state: SessionState) {
            let i = &mut *self.0.lock().unwrap();
            for ((c, key), (_, s)) in i.sessions.iter_mut().filter(|((_, k), _)| k.peer == peer) {
                let previous = std::mem::replace(s, state);
                let diag = if state == SessionState::Down {
                    Diag::ControlExpired
                } else {
                    Diag::None
                };
                if previous != state {
                    i.sinks.get_mut(c).unwrap()(BfdEvent {
                        key: *key,
                        state,
                        previous,
                        diag,
                        remote_control_plane_independent: false,
                    });
                }
            }
        }
    }

    struct Client(u64, Arc<Mutex<Inner>>);

    impl Bfd for MockBfd {
        fn connect(&self, _: &str, sink: EventSink) -> Result<Box<dyn BfdClient>, BfdClosed> {
            let mut i = self.0.lock().unwrap();
            i.next += 1;
            let id = i.next;
            i.sinks.insert(id, sink);
            Ok(Box::new(Client(id, self.0.clone())))
        }
    }

    impl BfdClient for Client {
        fn register(&self, key: SessionKey, params: SessionParams) -> Result<(), BfdClosed> {
            let i = &mut *self.1.lock().unwrap();
            if let Some(s) = i.sessions.get_mut(&(self.0, key)) {
                s.0 = params;
                return Ok(());
            }
            // Another client may have the same one.
            let state = i.sessions.iter().find(|s| s.0.1 == key).map_or(SessionState::Down, |s| s.1.1);
            i.sessions.insert((self.0, key), (params, state));
            i.sinks.get_mut(&self.0).unwrap()(BfdEvent {
                key,
                state,
                previous: state,
                diag: Diag::None,
                remote_control_plane_independent: false,
            });
            Ok(())
        }
        fn deregister(&self, key: &SessionKey) -> Result<(), BfdClosed> {
            self.1.lock().unwrap().sessions.remove(&(self.0, *key));
            Ok(())
        }
    }

    impl Drop for Client {
        fn drop(&mut self) {
            let mut i = self.1.lock().unwrap();
            i.sinks.remove(&self.0);
            i.sessions.retain(|(c, _), _| *c != self.0);
        }
    }

    #[test]
    fn mock() {
        let (tx, rx) = std::sync::mpsc::channel();
        let bfd = MockBfd::new();
        let c = bfd
            .connect("test", Box::new(move |e| tx.send(e).unwrap()))
            .unwrap();
        let peer = "192.0.2.1".parse().unwrap();
        let key = SessionKey::single_hop(peer, 3, VrfId::DEFAULT);
        c.register(key, SessionParams::default()).unwrap();
        assert!(!rx.recv().unwrap().failed());
        bfd.set(peer, SessionState::Up);
        assert_eq!(rx.recv().unwrap().state, SessionState::Up);
        bfd.set(peer, SessionState::Down);
        assert!(rx.recv().unwrap().failed());
        drop(c);
        assert!(bfd.sessions().is_empty());
    }
}
