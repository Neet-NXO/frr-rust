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
        Box::new(core::Core { names_machine: true }),
        Box::new(zebra::module::ZebraModule { graceful: Duration::from_secs(a.graceful), retain: a.retain }),
        Box::new(bfd::MODULE),
        Box::new(frr_bgp::module::BgpModule),
        Box::new(ldp::MODULE),
        Box::new(rip::RIP),
        Box::new(rip::RIPNG),
        Box::new(ospf::Ospf { api: a.ospf_api }),
        Box::new(ospf::Ospf6),
        Box::new(isis::Isis),
        Box::new(isis::OpenFabric),
        Box::new(vrrp::MODULE),
        Box::new(mlag::MODULE),
        Box::new(frr_pim::run::PimModule::<false>),
        Box::new(frr_pim::run::PimModule::<true>),
        Box::new(nhrp::MODULE),
        Box::new(eigrp::MODULE),
        Box::new(babel::MODULE),
        Box::new(srte::MODULE),
    ]
}

fn main() -> ExitCode {
    app::main(modules, SERVICES, frr::code::CODES)
}
