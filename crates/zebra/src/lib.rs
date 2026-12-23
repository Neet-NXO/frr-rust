//! Linux interface, address, VRF and route manager: the zebra part of FRR.

pub mod cli;
pub mod config;
pub mod dplane;
pub mod net;
pub mod nl;
pub mod rib;
pub mod server;
pub mod table;

pub use server::{Handle, Options, Zebra};

/// Log to standard error, where systemd picks it up.
#[macro_export]
macro_rules! log {
    ($($a:tt)*) => { eprintln!("zebra: {}", format_args!($($a)*)) };
}
