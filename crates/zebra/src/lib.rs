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

/// To be called first by a process that runs the RIB. All threads then share one
/// heap: what one allocates, another frees, and memory that is free in the heaps of
/// single threads is not returned to the system.
pub fn use_one_heap() {
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
}
