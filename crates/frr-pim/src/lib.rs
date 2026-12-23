//! Multicast routing: PIM-SM, SSM and DM with IGMP, MSDP, BSR and Auto-RP for
//! IPv4 (FRR's pimd) and with MLD and BSR for IPv6 (pim6d).
//!
//! * [`wire`]: packet formats.
//! * [`engine`]: the protocols, for one VRF and address family. It has no
//!   sockets and no clock, so whole networks can be simulated in a test.

pub mod engine;
pub mod kernel;
pub mod wire;
