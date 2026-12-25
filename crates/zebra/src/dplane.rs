//! The thread that writes routes and next hop objects into the kernel.

use crate::nl::{self, MsgBuf, Msgs, NlSock};
use crate::fpm::Tap;
use rib_api::{Prefix, Proto};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::mpsc::Receiver;

/// What a message in a batch was about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// `installed`: the protocol whose route is being written, `None` for a delete.
    Route { vrf: u32, prefix: Prefix, installed: Option<Proto> },
    Nexthop(u32),
    Group(u32),
    Label(u32),
    /// A MAC or neighbor entry.
    Neighbor,
    Delete,
}

/// Messages for the kernel. The sequence number of a message is its index.
#[derive(Default)]
pub struct Batch {
    pub msgs: MsgBuf,
    pub keys: Vec<Key>,
    /// Contains a replacement of a next hop group that routes may be using.
    pub replaces_group: bool,
    /// IPv6 routes in it may have either of the metrics of [`crate::inline`].
    pub two_metrics: bool,
}

pub struct Done {
    pub keys: Vec<Key>,
    /// (index, errno)
    pub errors: Vec<(u32, i32)>,
    /// The outcome is not fully known.
    pub lost: bool,
}

/// While `net.ipv4.nexthop_compat_mode` is on, replacing a next hop makes the
/// kernel announce every route that uses it: a million messages for what should
/// be one. It is switched off around such replacements only, as it also makes
/// `ip route` show the gateway instead of just an id.
struct CompatMode(Option<File>);

impl CompatMode {
    fn open() -> CompatMode {
        let f = File::options().read(true).write(true).open("/proc/sys/net/ipv4/nexthop_compat_mode").ok();
        CompatMode(f.filter(|f| {
            let mut b = [0; 1];
            f.read_at(&mut b, 0).is_ok() && b[0] == b'1'
        }))
    }
    fn set(&self, on: bool) {
        if let Some(f) = &self.0 {
            let _ = f.write_at(if on { b"1\n" } else { b"0\n" }, 0);
        }
    }
}

impl Drop for CompatMode {
    fn drop(&mut self) {
        self.set(true);
    }
}

pub fn run(mut sock: NlSock, rx: Receiver<Batch>, tap: &Tap, mut done: impl FnMut(Done)) {
    let compat = CompatMode::open();
    while let Ok(mut b) = rx.recv() {
        if b.keys.is_empty() {
            continue;
        }
        b.msgs.ack_last();
        if b.replaces_group {
            compat.set(false);
        }
        let r = write(&mut sock, &b);
        if b.replaces_group {
            compat.set(true);
        }
        let (errors, lost) = r.unwrap_or_else(|e| {
            crate::log!("writing routes to the kernel: {e}");
            (vec![], true)
        });
        if !b.two_metrics {
            tap.push(b.msgs.buf);
        } else if tap.active() {
            tap.push(crate::inline::export(&b));
        }
        done(Done { keys: b.keys, errors, lost });
    }
}

fn write(sock: &mut NlSock, b: &Batch) -> io::Result<(Vec<(u32, i32)>, bool)> {
    sock.send(&b.msgs.buf)?;
    let last = b.keys.len() as u32 - 1;
    let (mut errors, mut acked) = (vec![], false);
    // All answers are queued before send() returns.
    loop {
        match sock.recv(false) {
            Ok(None) => return Ok((errors, !acked)),
            Ok(Some(buf)) => {
                for m in Msgs(buf).filter(nl::is_error) {
                    acked |= m.seq == last;
                    if nl::error_of(&m) != 0 {
                        errors.push((m.seq, nl::error_of(&m)));
                    }
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => acked = false,
            Err(e) => return Err(e),
        }
    }
}
