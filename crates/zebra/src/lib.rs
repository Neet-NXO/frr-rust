//! Linux interface, address, VRF and route manager: the zebra part of FRR.

pub mod cli;
pub mod config;
pub mod dplane;
pub mod fpm;
pub mod json;
pub mod module;
pub mod net;
pub mod nl;
pub mod rib;
pub mod server;
pub mod table;

pub use server::{Handle, Options, Zebra};

/// Log through the host, or to standard error without one.
#[macro_export]
macro_rules! log {
    ($($a:tt)*) => { module_api::info!($($a)*) };
}
