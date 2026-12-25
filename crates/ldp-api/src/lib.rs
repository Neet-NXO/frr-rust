//! What IGPs need from LDP: synchronization (RFC 5443, RFC 6138) and the labels of
//! distant routers for remote loop-free alternates (RFC 7490).
//!
//! An IGP with `mpls ldp-sync` advertises the highest metric for a link until LDP
//! has exchanged labels on it, so that no labeled traffic is sent into a hole.
//!
//! ```ignore
//! let sub = ctx.services().watch::<dyn LdpSync>(move |s| tx.send(Msg::Ldp(s)));
//! // on the thread of the protocol, whenever the service (re)appears:
//! self.sync = service.map(|s| s.watch(Box::new(move |ifindex, up| ...)));
//! ```
//!
//! While the service is missing, or for interfaces that have not been
//! reported, there is no synchronization: LDP is not running there. As FRR does,
//! stop waiting after the configured hold time.
//!
//! In an upgrade another process of LDP takes the place of the first: one service follows
//! the other, without `None` between them. The new one knows all that the old one knew. So
//! ask it the same again, and then compare: only what is different has changed.
//!
//! For the labels, say which ones with [`LdpSync::remote_labels`]. LDP has a
//! targeted session with each of these routers for as long as somebody asks.

pub mod ipc;

use serde::{Deserialize, Serialize};
use rib_api::Prefix;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

/// The address of a distant router and a prefix that it has a label for.
pub type Tunnel = (Ipv4Addr, Prefix);

/// How to get a packet to a distant router, and from there to the prefix.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteLabels {
    /// Its label for the prefix.
    pub label: u32,
    /// Addresses of our neighbours, and the label that each has for the way to it.
    pub hops: Vec<(IpAddr, u32)>,
}

/// Gets what is new about a tunnel: the labels, or that they are gone.
pub type TunnelSink = Box<dyn Fn(Tunnel, Option<RemoteLabels>) + Send + Sync>;

/// Somebody who wants to know labels, until this is dropped.
pub trait Asking: Send + Sync {
    /// All that is wanted from now on. What is known of the tunnels that are new in it comes at
    /// once, for each of them: also that there are no labels (yet).
    fn want(&self, all: BTreeSet<Tunnel>);
}

/// Registered by the LDP module in the services. Using it does not start LDP.
pub trait LdpSync: Send + Sync {
    /// Calls `sink` at once for every interface that is in sync, before this returns, then
    /// for every change, with the ifindex and whether it is. `sink` must not block and must
    /// not call this service. Ends when the result is dropped.
    fn watch(&self, sink: Box<dyn Fn(u32, bool) + Send + Sync>) -> Box<dyn Send + Sync>;

    /// Calls `sink` for the tunnels that are wanted later, under the same
    /// conditions.
    fn remote_labels(&self, sink: TunnelSink) -> Box<dyn Asking>;
}
