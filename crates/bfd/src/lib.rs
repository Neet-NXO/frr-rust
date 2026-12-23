//! Bidirectional Forwarding Detection (RFC 5880, 5881, 5883) and Seamless BFD
//! (RFC 7880, 7881), the counterpart of FRR's bfdd.
//!
//! Other modules use it through the service `dyn bfd_api::Bfd`, operators through
//! the `bfd` section of the configuration.

pub mod config;
pub mod frames;
mod manager;
pub mod packet;
pub mod session;
mod show;
mod store;

pub use manager::Manager;

pub const MODULE: proto_rt::ProtoModule<Manager> = proto_rt::ProtoModule::new();
