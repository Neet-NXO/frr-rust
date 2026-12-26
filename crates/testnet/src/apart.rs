//! A RIB as in a process of its own: it has other [`Services`], and the protocols reach it
//! through a socket. So another one can take over from it, together with their connections.

use bfd_api::Bfd;
use module_api::{Services, Subscription};
use process::child::{ServiceDef, RIB};
use process::services::SERVICES;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// What the RIB of the moment has.
#[derive(Clone)]
pub(crate) struct Apart {
    pub services: Services,
    _bfd: Arc<Subscription>,
}

pub(crate) struct Front {
    listener: UnixListener,
    def: &'static ServiceDef,
    now: Mutex<Option<(Apart, Subscription)>>,
    _client: Subscription,
}

impl Apart {
    /// For static routes with BFD.
    pub fn new(others: &Services) -> Apart {
        let services = Services::default();
        let (to, there) = (services.clone(), Mutex::new(None));
        let bfd = others.watch::<dyn Bfd>(move |b| {
            let mut g = there.lock().unwrap_or_else(PoisonError::into_inner);
            *g = b.map(|b| to.provide::<dyn Bfd>(b));
        });
        Apart { services, _bfd: bfd.into() }
    }
}

impl Front {
    pub fn new(dir: &Path, a: Apart, others: &Services) -> Front {
        let def = SERVICES.iter().find(|d| d.name == RIB).unwrap();
        let path = dir.join("rib.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let f = Front { _client: (def.client)(others, &path).unwrap(), listener, def, now: Mutex::default() };
        f.offer(Some(a));
        f
    }

    /// The connections go to this one, or first to nobody.
    pub fn offer(&self, a: Option<Apart>) {
        let mut now = self.now.lock().unwrap();
        *now = None;
        *now = a.map(|a| (a.clone(), (self.def.server)(&a.services, self.listener.try_clone().unwrap())));
    }
}
