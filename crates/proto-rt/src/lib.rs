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
pub mod mib;
pub mod news;
#[doc(hidden)]
pub mod records;
pub mod rng;
pub mod service;
pub mod small;
pub mod sock;
pub mod timers;
pub mod wire;

pub use ifaces::Ifaces;
pub use news::News;
pub use rng::Rng;
pub use service::{demand, Handle, Lazy, ProtoModule, Protocol, Watch};
pub use small::SmallMap;
pub use sock::{Meta, SendOpt, Sock};
pub use timers::Timers;

/// `write!` to a `String`, which cannot fail.
#[macro_export]
macro_rules! put {
    ($o:expr, $($t:tt)*) => {{ use std::fmt::Write as _; let _ = $o.write_fmt(format_args!($($t)*)); }};
}
/// `writeln!` to a `String`, which cannot fail.
#[macro_export]
macro_rules! putln {
    ($o:expr) => { $o.push('\n') };
    ($o:expr, $($t:tt)*) => {{ $crate::put!($o, $($t)*); $o.push('\n'); }};
}
