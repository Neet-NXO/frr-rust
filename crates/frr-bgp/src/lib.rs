//! BGP-4 for frr-rust.
//!
//! See `README.md` in this crate for the architecture.

pub mod blob;
pub mod bmp;
mod columns;
mod commands;
pub mod config;
pub mod daemon;
pub mod debug;
pub mod decision;
pub mod engine;
pub mod module;
pub mod policy;
pub mod rpki;
pub mod scope;
pub mod session;
pub mod store;
pub mod table;
mod text;
#[doc(hidden)]
pub mod testing;
pub mod wire;
