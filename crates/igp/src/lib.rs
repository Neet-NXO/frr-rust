//! What OSPFv2, OSPFv3 and IS-IS share.
//!
//! The protocol engines are pure state machines: packets, time, interface
//! changes and commands go in, packets and route changes come out. All input and
//! output is in [`rt`] and [`sock`], so that a whole network of routers can be
//! simulated in one test, in virtual time.

pub mod auth;
pub mod cfg;
pub mod cksum;
pub mod graph;
pub mod inst;
pub mod lfa;
pub mod mib;
pub mod rt;
pub mod sock;
pub mod sr;
pub mod te;
pub mod ted;
pub mod throttle;
pub mod timer;
pub mod wire;

pub use serde_json as json;
