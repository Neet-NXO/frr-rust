//! EIGRP for IPv4 (RFC 7868). See README.md.

pub mod config;
pub mod dual;
pub mod engine;
pub mod manager;
mod mib;
pub mod packet;
pub mod show;
#[cfg(test)]
mod sim;

pub const MODULE: proto_rt::ProtoModule<manager::Manager> = proto_rt::ProtoModule::new();
