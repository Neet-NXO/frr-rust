//! Label Distribution Protocol, the counterpart of FRR's ldpd.
//!
//! [`engine`] does discovery and sessions, `bindings` decides on labels, `pw` does
//! the signaling of pseudowires; none of them know about sockets.
//! [`Manager`] owns those and talks to the RIB.

mod bindings;
pub mod config;
pub mod engine;
mod manager;
mod mib;
pub mod packet;
mod pw;
mod show;
#[cfg(test)]
mod sim;

pub use manager::Manager;

pub const MODULE: proto_rt::ProtoModule<Manager> = proto_rt::ProtoModule::new();
