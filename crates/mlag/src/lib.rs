//! Two routers that hosts are attached to with one bond each (MLAG, also CLAG or vPC). See
//! README.md.
//!
//! * [`config`]: the section `mlag` and `mlag id N` below bonds.
//! * [`wire`]: what the two routers say to each other.
//! * [`engine`]: decides who does what. It has no sockets, and time is given to it.
//! * [`manager`]: sockets, and the connections to the RIB and to PIM.
//! * [`handover`]: gives all of it to a new process.
//!
//! What this means for bridge and bonds is up to the RIB (`rib_api::MlagSetup`).

pub mod config;
pub mod engine;
mod handover;
pub mod manager;
mod show;
#[cfg(test)]
mod sim;
pub mod wire;

pub const MODULE: proto_rt::ProtoModule<manager::Manager> = proto_rt::ProtoModule::new();
