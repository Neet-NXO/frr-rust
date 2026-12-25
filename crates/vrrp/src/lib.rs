//! VRRP versions 2 and 3, for IPv4 and IPv6. See README.md.

pub mod config;
pub mod engine;
mod handover;
pub mod manager;
pub mod packet;
mod show;
#[cfg(test)]
mod sim;

pub const MODULE: proto_rt::ProtoModule<manager::Manager> = proto_rt::ProtoModule::new();
