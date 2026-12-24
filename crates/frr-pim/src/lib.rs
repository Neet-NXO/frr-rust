//! Multicast routing: PIM-SM, SSM and DM with IGMP, MSDP, BSR and Auto-RP for
//! IPv4 (FRR's pimd) and with MLD and BSR for IPv6 (pim6d).
//!
//! * [`wire`]: packet formats.
//! * [`engine`]: the protocols, for one VRF and address family. It has no
//!   sockets and no clock, so whole networks can be simulated in a test.
//! * [`kernel`] and [`io`]: sockets and the kernel's forwarding cache.
//! * [`mlag`]: the connection to the module that knows the other router of an MLAG pair.
//! * [`run`]: the modules `pim` and `pim6` for the host.

pub mod cli;
mod commands;
pub mod debug;
pub mod engine;
pub mod io;
pub mod kernel;
pub mod mlag;
pub mod run;
mod show;
pub mod wire;

/// Multicast routing for IPv4.
pub static PIM: run::PimModule<false> = run::PimModule;
/// Multicast routing for IPv6.
pub static PIM6: run::PimModule<true> = run::PimModule;
