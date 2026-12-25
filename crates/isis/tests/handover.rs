//! The work of a router goes over to another process, and nobody notices. All other tests
//! are here once more, with routers that are replaced all the time: see `common`.

#[path = "basic.rs"]
mod basic;
#[path = "fabric.rs"]
mod fabric;
#[path = "lfa.rs"]
mod lfa;
#[path = "lfa_frr.rs"]
mod lfa_frr;
#[path = "snmp.rs"]
mod snmp;
