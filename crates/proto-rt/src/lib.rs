//! What the smaller routing protocols (BFD, LDP, RIP, VRRP, ...) share.
//!
//! Each protocol is a library with two layers: an engine that knows nothing of
//! sockets or clocks and can be tested in simulated time, and a [`Protocol`]
//! around it that owns the sockets. [`ProtoModule`] makes a
//! [`module_api::Module`] of that. The protocol gets a thread of its own once
//! there is something for it to do.

pub mod auth;
pub mod cli;
pub mod ifaces;
pub mod rng;
pub mod service;
pub mod sock;
pub mod timers;
pub mod wire;

pub use cli::Keychain;
pub use ifaces::Ifaces;
pub use rng::Rng;
pub use service::{Handle, Lazy, ProtoModule, Protocol, Watch};
pub use sock::{Meta, SendOpt, Sock};
pub use timers::Timers;
