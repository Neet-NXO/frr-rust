//! What a process that runs one module consists of, besides the module: how it starts and
//! ends ([`child`]), what the management asks of it ([`remote`]), how it reaches the
//! modules in other processes ([`services`]), logging and SNMP.
//!
//! This is a crate of its own because an upgrade leaves a process alone if nothing in it has
//! changed (`frr::code`). The main process, the management and the command line are in the
//! crate `frr`: changes there are none to a protocol's process.

pub mod agentx;
pub mod child;
pub mod logging;
pub mod remote;
pub mod run;
pub mod services;
pub mod settings;

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How long the RIB keeps the routes of a module that restarts.
pub const HOLD: Duration = Duration::from_secs(300);

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
