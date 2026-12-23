//! FRR: all routing protocols behind one program.

use frr::app::{self, Args};
use frr::child::ServiceDef;
use frr::core;
use module_api::Module;
use std::process::ExitCode;
use std::time::Duration;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Every protocol, in the order in which they start.
fn modules(a: &Args) -> Vec<Box<dyn Module>> {
    vec![
        Box::new(core::Core),
        Box::new(zebra::module::ZebraModule { graceful: Duration::from_secs(a.graceful), retain: a.retain }),
    ]
}

/// Interfaces between protocols.
const SERVICES: &[ServiceDef] = &[];

fn main() -> ExitCode {
    app::main(modules, SERVICES)
}
