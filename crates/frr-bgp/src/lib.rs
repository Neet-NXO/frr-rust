//! BGP-4 for frr-rust.
//!
//! See `README.md` in this crate for the architecture.

pub mod blob;
pub mod config;
pub mod daemon;
pub mod decision;
pub mod engine;
pub mod policy;
pub mod rpki;
pub mod session;
pub mod store;
pub mod table;
#[doc(hidden)]
pub mod testing;
pub mod wire;
