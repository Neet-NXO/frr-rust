//! Segment routing traffic engineering: policies (RFC 9256), whose paths are
//! configured or come from path computation elements (PCEP: RFC 5440, 8231,
//! 8281, 8408, 8664).

pub mod config;
mod handover;
pub mod manager;
pub mod packet;
pub mod pcep;
pub mod policy;
pub mod show;
#[cfg(test)]
mod sim;
pub mod ted;

pub const MODULE: proto_rt::ProtoModule<manager::Manager> = proto_rt::ProtoModule::new();
