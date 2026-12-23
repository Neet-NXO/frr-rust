//! LDP-IGP synchronization (RFC 5443, RFC 6138).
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

pub mod ipc;

/// Registered by the LDP module in the services. Using it does not start LDP.
pub trait LdpSync: Send + Sync {
    /// Calls `sink` at once for every interface that is in sync, then for every
    /// change, with the ifindex and whether it is. `sink` must not block and must
    /// not call this service. Ends when the result is dropped.
    fn watch(&self, sink: Box<dyn Fn(u32, bool) + Send + Sync>) -> Box<dyn Send + Sync>;
}
