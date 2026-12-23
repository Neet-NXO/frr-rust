//! RIP and RIPng, the counterparts of FRR's ripd and ripngd.
//!
//! Both are the same protocol but for addresses, packets and a few features, so
//! there is one [`engine`], with one instance per VRF, that does no I/O.
//! [`Manager`] owns the sockets and talks to the RIB and to BFD.

pub mod config;
pub mod engine;
mod manager;
mod mib;
pub mod packet;
mod show;
#[cfg(test)]
mod sim;

pub use manager::Manager;

pub const RIP: proto_rt::ProtoModule<Manager<false>> = proto_rt::ProtoModule::new();
pub const RIPNG: proto_rt::ProtoModule<Manager<true>> = proto_rt::ProtoModule::new();
