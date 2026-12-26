//! OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) in one engine.
//!
//! Adjacencies, flooding and route calculation are the same in both versions.
//! What differs is mostly the layout of packets and LSAs, in [`codec`].

pub mod api;
pub mod codec;
pub mod conf;
pub mod engine;
mod flood;
mod gr;
pub mod handover;
pub mod lfa;
pub mod lsa;
pub mod mib;
pub mod module;
mod nbr;
pub mod opaque;
mod orig;
pub mod packet;
pub mod spf;
mod show;
mod show6;
pub mod te;
mod ted;
pub mod sr;
mod syntax;

pub use module::{Ospf, Ospf6};
