//! The program around the protocols. The main process ([`guard`]) starts and
//! supervises the others: the management ([`host`]) with the configuration and
//! the command line, and one per protocol ([`process::child`]).

pub mod app;
pub mod capabilities;
pub mod check;
pub mod code;
pub mod core;
pub mod edit;
pub mod gone;
pub mod grammar;
pub mod guard;
pub mod host;
pub mod hostname;
pub mod kept;
pub mod lists;
pub mod monitor;
pub mod notices;
pub mod pager;
pub mod password;
pub mod plain;
pub mod saving;
pub mod search;
pub mod server;
pub mod session;
pub mod telnet;
pub mod tree;
pub mod upgrade;
pub mod values;

pub use host::Host;
pub use process::{agentx, child, logging, remote, services};
