//! The end of a connection when another process takes the place of BFD. By itself, as this
//! changes something for the whole process.

use bfd_api::ipc::{connect, serve};
use bfd_api::*;
use rib_api::{wire, VrfId};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Does nothing but keep the sinks, like BFD when it no longer listens to clients.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<EventSink>>>);
struct Nobody;

impl Bfd for Kept {
    fn connect(&self, _: &str, sink: EventSink) -> Result<Box<dyn BfdClient>, BfdClosed> {
        self.0.lock().unwrap().push(sink);
        Ok(Box::new(Nobody))
    }
}
impl BfdClient for Nobody {
    fn register(&self, _: SessionKey, _: SessionParams) -> Result<(), BfdClosed> {
        Ok(())
    }
    fn deregister(&self, _: &SessionKey) -> Result<(), BfdClosed> {
        Ok(())
    }
}
impl Kept {
    fn tell(&self, state: SessionState, previous: SessionState) -> usize {
        let mut all = self.0.lock().unwrap();
        let ev = BfdEvent { key: key(), state, previous, diag: Diag::None, remote_control_plane_independent: false };
        all.iter_mut().for_each(|k| k(ev));
        all.len()
    }
}

fn key() -> SessionKey {
    SessionKey::single_hop("192.0.2.1".parse().unwrap(), 3, VrfId::DEFAULT)
}

fn until(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Clients learn everything that BFD thinks they know, and none can delay its end.
#[test]
fn last_words() {
    use SessionState::{Down, Up};
    let path = std::env::temp_dir().join(format!("bfd-last-{}", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    wire::successor_follows();
    for bfd_ends in [false, true] {
        let bfd = Kept::default();
        let server = serve(listener.try_clone().unwrap(), Arc::new(bfd.clone()), Arc::new(|| {})).unwrap();
        let (tx, rx) = channel();
        let c = connect(&path, "test", Box::new(move |e| tx.send(e).unwrap())).unwrap();
        // This one asks for the same, but never reads.
        let mut stuck = wire::dial(&path, wire::USE).unwrap();
        let mut hello = vec![];
        wire::put_message(&(0u8, "stuck"), &mut hello);
        wire::put_message(&(1u8, key(), SessionParams::default(), 1u64), &mut hello);
        stuck.write_all(&hello).unwrap();
        c.register(key(), SessionParams::default()).unwrap();
        until("two clients", || bfd.tell(Up, Up) == 2 && rx.try_recv().is_ok());
        // More than the kernel keeps for them.
        for _ in 0..1000 {
            bfd.tell(Down, Up);
            bfd.tell(Up, Down);
        }
        let t = Instant::now();
        if bfd_ends {
            bfd.0.lock().unwrap().clear();
        } else {
            drop(server);
        }
        until("the end", || c.register(key(), SessionParams::default()).is_err());
        // It has another connection now.
        drop(c);
        assert_eq!(rx.try_iter().filter(BfdEvent::failed).count(), 1000);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }
    std::fs::remove_file(&path).unwrap();
}
