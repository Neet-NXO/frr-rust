//! The interfaces between protocols, across processes.

use crate::child::{ServiceDef, RIB};
use crate::host::lock;
use module_api::rib_api::{ipc, wire, EventSink, Proto, RibClient, RibClosed};
use module_api::*;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const SERVICES: &[ServiceDef] = &[ServiceDef { name: RIB, owner: "zebra", client: rib_client, server: rib_server }];

struct Rib(PathBuf);
impl RibService for Rib {
    fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        ipc::connect(&self.0, proto, sink).map_err(|e| {
            warn!("{}: {e}", self.0.display());
            RibClosed
        })
    }
}

fn rib_client(s: &Services, path: &Path) -> Subscription {
    s.provide::<dyn RibService>(Arc::new(Rib(path.into())))
}

fn rib_server(s: &Services, l: UnixListener) -> Subscription {
    serve_while_provided::<dyn RibService>(s, l, |l, rib| ipc::serve(l, rib, Arc::new(|| {})))
}

/// Answer on the socket for as long as the module provides the service.
fn serve_while_provided<T: ?Sized + Send + Sync + 'static>(
    s: &Services,
    l: UnixListener,
    serve: impl Fn(UnixListener, Arc<T>) -> std::io::Result<wire::Acceptor> + Send + Sync + 'static,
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
