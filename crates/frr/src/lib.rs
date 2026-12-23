//! The program around the protocols. The main process ([`guard`]) starts and
//! supervises the others: the management ([`host`]) with the configuration and
//! the command line, and one per protocol ([`child`]).

pub mod app;
pub mod check;
pub mod child;
pub mod core;
pub mod grammar;
pub mod guard;
pub mod host;
pub mod logging;
pub mod remote;
pub mod server;
pub mod services;
pub mod session;
pub mod tree;

pub use host::Host;
