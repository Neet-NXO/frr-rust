//! The configuration and the state as YANG data, with the modules of FRR.

pub mod config;
pub mod data;
pub mod edit;
pub mod grpc;
mod line;
pub mod map;
pub mod netconf;
#[allow(clippy::all)]
pub mod proto;
pub mod rules;
pub mod schema;
pub mod state;
pub mod store;
