//! The interfaces between protocols, across processes.

use bfd_api::{Bfd, BfdClient, BfdClosed};
use crate::child::{ServiceDef, RIB};
use crate::lock;
use module_api::rib_api::{ipc, wire, EventSink, Proto, RibClient, RibClosed};
use ldp_api::LdpSync;
use mlag_api::Mlag;
use module_api::*;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use ted_api::Provider;

pub const SERVICES: &[ServiceDef] = &[
    ServiceDef { name: RIB, owner: "zebra", users: &[], client: rib_client, server: rib_server },
    ServiceDef { name: "bfd", owner: "bfd", users: &[], client: bfd_client, server: bfd_server },
    ServiceDef { name: "ldp", owner: "ldp", users: &[], client: ldp_client, server: ldp_server },
    ServiceDef { name: "mlag", owner: "mlag", users: &["pim", "pim6"], client: mlag_client, server: mlag_server },
    ServiceDef { name: "ted-ospf", owner: "ospf", users: TED_USERS, client: ted_client::<{ ted_api::OSPF }>, server: ted_server::<{ ted_api::OSPF }> },
    ServiceDef { name: "ted-ospf6", owner: "ospf6", users: TED_USERS, client: ted_client::<{ ted_api::OSPF6 }>, server: ted_server::<{ ted_api::OSPF6 }> },
    ServiceDef { name: "ted-isis", owner: "isis", users: TED_USERS, client: ted_client::<{ ted_api::ISIS }>, server: ted_server::<{ ted_api::ISIS }> },
    ServiceDef { name: "ted-openfabric", owner: "openfabric", users: TED_USERS, client: ted_client::<{ ted_api::FABRIC }>, server: ted_server::<{ ted_api::FABRIC }> },
];
/// Who asks for the databases of link state protocols: BGP for BGP-LS, the other one for paths.
const TED_USERS: &[&str] = &["bgp", "srte"];

struct Rib(PathBuf);
impl RibService for Rib {
    fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        ipc::connect(&self.0, proto, sink).map_err(|e| {
            warn!("{}: {e}", self.0.display());
            RibClosed
        })
    }
}

fn rib_client(s: &Services, path: &Path) -> Option<Subscription> {
    Some(s.provide::<dyn RibService>(Arc::new(Rib(path.into()))))
}

fn rib_server(s: &Services, l: UnixListener) -> Subscription {
    while_provided::<dyn RibService, _>(s, l, |l, rib| ipc::serve(l, rib, Arc::new(|| {})))
}

struct RemoteBfd(PathBuf);
impl Bfd for RemoteBfd {
    fn connect(&self, name: &str, sink: bfd_api::EventSink) -> Result<Box<dyn BfdClient>, BfdClosed> {
        bfd_api::ipc::connect(&self.0, name, sink).map_err(|e| {
            warn!("{}: {e}", self.0.display());
            BfdClosed
        })
    }
}

fn bfd_client(s: &Services, path: &Path) -> Option<Subscription> {
    Some(s.provide::<dyn Bfd>(Arc::new(RemoteBfd(path.into()))))
}

fn bfd_server(s: &Services, l: UnixListener) -> Subscription {
    serve_while_provided::<dyn Bfd>(s, l, |l, b| bfd_api::ipc::serve(l, b, Arc::new(|| {})))
}

fn ldp_client(s: &Services, path: &Path) -> Option<Subscription> {
    match ldp_api::ipc::connect(path) {
        Ok(l) => Some(s.provide::<dyn LdpSync>(l)),
        // It went away again.
        Err(_) => None,
    }
}

fn ldp_server(s: &Services, l: UnixListener) -> Subscription {
    serve_while_provided::<dyn LdpSync>(s, l, |l, p| ldp_api::ipc::serve(l, p, Arc::new(|| {})))
}

struct RemoteMlag(PathBuf);
impl Mlag for RemoteMlag {
    fn connect(&self, ipv6: bool, sink: mlag_api::EventSink) -> Result<Box<dyn mlag_api::Client>, mlag_api::Closed> {
        mlag_api::ipc::connect(&self.0, ipv6, sink).map_err(|e| {
            warn!("{}: {e}", self.0.display());
            mlag_api::Closed
        })
    }
}

fn mlag_client(s: &Services, path: &Path) -> Option<Subscription> {
    Some(s.provide::<dyn Mlag>(Arc::new(RemoteMlag(path.into()))))
}

fn mlag_server(s: &Services, l: UnixListener) -> Subscription {
    serve_while_provided::<dyn Mlag>(s, l, |l, m| mlag_api::ipc::serve(l, m, Arc::new(|| {})))
}

fn ted_client<const P: usize>(s: &Services, path: &Path) -> Option<Subscription> {
    Some(s.provide(Arc::new(Provider::<P>(ted_api::ipc::remote(path)))))
}

fn ted_server<const P: usize>(s: &Services, l: UnixListener) -> Subscription {
    serve_while_provided::<Provider<P>>(s, l, |l, p| ted_api::ipc::serve(l, p.0.clone(), Arc::new(|| {})))
}

/// Answer on the socket for as long as the module provides the service.
fn serve_while_provided<T: ?Sized + Send + Sync + 'static>(
    s: &Services,
    l: UnixListener,
    serve: impl Fn(UnixListener, Arc<T>) -> std::io::Result<wire::Acceptor> + Send + Sync + 'static,
) -> Subscription {
    while_provided(s, l, serve)
}

/// `A` serves until it is dropped.
fn while_provided<T: ?Sized + Send + Sync + 'static, A: Send + 'static>(
    s: &Services,
    l: UnixListener,
    serve: impl Fn(UnixListener, Arc<T>) -> std::io::Result<A> + Send + Sync + 'static,
) -> Subscription {
    let running = Mutex::new(None);
    s.watch::<T>(move |v| {
        let mut g = lock(&running);
        // The old one first: both would take connections from the same socket.
        *g = None;
        if let Some(v) = v {
            match l.try_clone().and_then(|l| serve(l, v)) {
                Ok(a) => *g = Some(a),
                Err(e) => error!("cannot offer a service to other modules: {e}"),
            }
        }
    })
}
