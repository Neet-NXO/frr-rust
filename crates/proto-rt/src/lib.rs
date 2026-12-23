//! What the smaller routing protocols (BFD, LDP, RIP, VRRP, ...) share.
//!
//! Each protocol is a library with two layers: an engine that knows nothing of
//! sockets or clocks and can be tested in simulated time, and a [`Protocol`]
//! around it that owns sockets and runs on a thread of its own, started by
//! [`Service::start`]. There is no global state: any number of instances can run
//! in one process, each in the network namespace of the thread that starts it.

pub mod auth;
pub mod cli;
pub mod ifaces;
pub mod service;
pub mod sock;
pub mod testnet;
pub mod timers;
pub mod wire;

pub use cli::{CmdError, CmdResult, Conf, Keychain, Reply, Shell};
pub use ifaces::Ifaces;
pub use service::{Control, Handle, Protocol, RibConnector, Service};
pub use sock::{Meta, SendOpt, Sock};
pub use timers::Timers;

/// Log to standard error, with the protocol's name in front.
#[macro_export]
macro_rules! log {
    ($who:expr, $($t:tt)*) => { eprintln!("{}: {}", $who, format_args!($($t)*)) };
}
