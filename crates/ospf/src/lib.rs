//! OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) in one engine.
//!
//! Adjacencies, flooding and route calculation are the same in both versions.
//! What differs is mostly the layout of packets and LSAs, in [`codec`].

pub mod codec;
pub mod conf;
pub mod engine;
mod flood;
mod gr;
pub mod lsa;
mod nbr;
mod orig;
pub mod packet;
pub mod spf;
pub mod sr;
