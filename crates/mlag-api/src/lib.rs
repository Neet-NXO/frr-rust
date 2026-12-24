//! The contract between multicast routing and MLAG, the module that looks after a pair of
//! routers to which the same hosts are attached.
//!
//! Only one of the two may forward a stream to these hosts. PIM tells what each entry costs
//! this router, hears what it costs the other one, and decides: both come to the same
//! result.
//!
//! When the service goes away, say because its process restarts, that says nothing about the
//! other router: PIM goes on for [`HOLD`] with what it knows.

pub mod ipc;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

/// What was heard stays valid for so long without the service.
pub const HOLD: Duration = Duration::from_secs(20);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    #[default]
    None,
    Primary,
    Secondary,
}

/// The two routers.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Pair {
    pub role: Role,
    /// The other router is there. If not, or if nothing is agreed yet, the primary forwards.
    pub peer: bool,
    /// It can be asked: its program of the same kind runs, and we have its entries. If not,
    /// both forward, because no packets get from one to the other.
    pub ready: bool,
    /// Interface to it, for packets.
    pub peerlink: String,
    /// The address of the VXLAN tunnels that only we have, and the one that both have.
    pub local: Option<IpAddr>,
    pub anycast: Option<IpAddr>,
    /// All that the other router has, to recognize what it sends.
    pub addresses: Vec<IpAddr>,
}

/// VRF, source (unspecified for all) and group.
pub type EntryKey = (String, IpAddr, IpAddr);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// `u32::MAX`: no way.
    pub cost: u32,
    /// For display. It follows from the costs.
    pub forwarder: bool,
}

/// First come the pair and all entries, then the changes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// `None`: nothing is known about the other router, so there is no pair.
    Pair(Option<Pair>),
    /// Of the other router. `None`: it has gone.
    Entry(EntryKey, Option<Entry>),
    /// The service has ended. Always the last event.
    Closed,
}

/// Must hand the event over and return at once.
pub type EventSink = Box<dyn FnMut(Event) + Send>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MLAG has ended")
    }
}
impl std::error::Error for Closed {}

pub trait Mlag: Send + Sync {
    /// One client for each address family.
    fn connect(&self, ipv6: bool, sink: EventSink) -> Result<Box<dyn Client>, Closed>;
}

/// Dropping it takes all entries back.
pub trait Client: Send + Sync {
    fn set_entry(&self, k: EntryKey, e: Option<Entry>) -> Result<(), Closed>;
    /// All entries that there are now have been told.
    fn complete(&self) -> Result<(), Closed>;
}
