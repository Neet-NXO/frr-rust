//! NHRP for DMVPN: hubs (next hop servers) and spokes (clients) on multipoint GRE
//! interfaces. See README.md.

pub mod config;
pub mod engine;
mod handover;
pub mod manager;
pub mod net;
pub mod packet;
mod routes;
mod show;
#[cfg(test)]
mod sim;
pub mod vici;

pub const MODULE: proto_rt::ProtoModule<manager::Manager> = proto_rt::ProtoModule::new();
