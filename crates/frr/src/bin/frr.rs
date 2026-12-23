//! FRR: all routing protocols behind one program.

use frr::app::{self, Args};
use frr::core;
use frr::services::SERVICES;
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
        Box::new(ospf::Ospf),
        Box::new(ospf::Ospf6),
        Box::new(isis::Isis),
        Box::new(isis::OpenFabric),
    ]
}

fn main() -> ExitCode {
    app::main(modules, SERVICES)
}
