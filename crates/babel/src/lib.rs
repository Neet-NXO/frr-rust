//! The Babel routing protocol (RFC 8966), with the extensions for round trip times (RFC 9616)
//! and radio channels as in FRR.

pub mod config;
pub mod engine;
pub mod manager;
pub mod packet;
pub mod show;
#[cfg(test)]
mod sim;

pub const MODULE: proto_rt::ProtoModule<manager::Manager> = proto_rt::ProtoModule::new();
