//! The socket that `vtysh` connects to.
//!
//! A request is one line. The answer is text, then a NUL byte, [`DONE`] or another of these,
//! the new prompt and a newline. A request that begins with a tab asks for completions of
//! what follows it. An answer that begins with [`LOCAL`] is a command that `vtysh` has to
//! execute itself.

use crate::notices::Notices;
use crate::plain::Plain;
use crate::session::Session;
use crate::Host;
use module_api::warn;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Longest accepted line.
const LINE: u64 = 1 << 20;

/// Make a socket, for root only or for the users of the command line too.
pub fn bind(path: &Path, users: bool) -> Result<UnixListener, String> {
    let e = |e: io::Error| format!("{}: {e}", path.display());
    // Left over from a crash.
    let _ = std::fs::remove_file(path);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(e)?;
    }
    // Nobody else may connect in the moment before the mode is set.
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
    let l = UnixListener::bind(path);
    rustix::process::umask(old);
    let l = l.map_err(e)?;
    // Whoever may connect may do everything, as with FRR's group `frrvty`.
    let group = nix::unistd::Group::from_name("frrvty").ok().flatten();
    if let Some(g) = group.filter(|_| users) {
        if std::os::unix::fs::chown(path, None, Some(g.gid.as_raw())).is_ok() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).map_err(e)?;
        }
    }
    Ok(l)
}

/// How a command went.
pub const DONE: u8 = b'0';
pub const FAILED: u8 = b'1';
/// Something goes on that outlasts this process. `upgrade follow N` tells what has happened
/// after N lines about it, with the same at the end for as long as there is more to come.
pub const FOLLOW: u8 = b'2';
/// An operational command could not do what it should. For FRR that is no error.
pub const WARNING: u8 = b'3';
/// After `exit`. The connection ends.
pub const LEFT: u8 = b'9';

/// Sent by a client that has a terminal, instead of a command.
pub const TERMINAL: &str = "\x01";
/// Sent at the end of a script: what it has entered is complete.
pub const FINISH: &str = "\x03";
/// Followed by a module: `vtysh -d` asks only for its configuration.
pub const ONLY: char = '\x05';
/// Followed by a line: whether it has no password in it, so that it can be kept.
pub const KEEP: char = '\x06';
/// Followed by a number of bytes, a space and the name of a file, and after the end of the
/// line by so many bytes: statements that are added to the configuration.
pub const LOAD: char = '\x07';
/// Before a line that is not part of an answer. Comes only between answers.
pub const NOTICE: u8 = 2;
/// Before a command with its words in full, such as `ping 192.0.2.1`.
pub const LOCAL: u8 = 4;

/// Commands that are being executed.
static BUSY: AtomicUsize = AtomicUsize::new(0);

/// Wait until those are answered that have been asked, for so long at most.
pub fn finish(wait: Duration) {
    let end = Instant::now() + wait;
    while BUSY.load(Ordering::Acquire) > 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Accept connections in the background.
pub fn serve(l: UnixListener, host: Arc<Host>) -> io::Result<()> {
    std::thread::Builder::new().name("vty".into()).spawn(move || {
        for s in l.incoming() {
            let r = s.and_then(|s| {
                let h = host.clone();
                std::thread::Builder::new().name("vty-client".into()).spawn(move || drop(client(s, h)))
            });
            if let Err(e) = r {
                warn!("cannot serve a command line: {e}");
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    })?;
    Ok(())
}

struct Busy;
impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.fetch_sub(1, Ordering::AcqRel);
    }
}

fn client(s: UnixStream, host: Arc<Host>) -> io::Result<()> {
    let mut out = BufWriter::with_capacity(1 << 16, s.try_clone()?);
    let mut input = BufReader::new(s);
    let mut session = Session::new(host.clone());
    session.trusted = true;
    if let Ok(c) = rustix::net::sockopt::socket_peercred(input.get_ref()) {
        let uid = c.uid.as_raw();
        session.name = nix::unistd::User::from_uid(uid.into()).ok().flatten().map_or_else(|| format!("user {uid}"), |u| u.name);
    }
    let mut line = String::new();
    // Only for those who sit at a terminal and have said so.
    let mut notices: Option<Arc<Notices>> = None;
    while !session.closed {
        while let (Some(n), true) = (&notices, input.buffer().is_empty()) {
            let mut fds = [sys::watch(input.get_ref(), false), sys::watch(&n.wake, false)];
            sys::poll(&mut fds, None);
            while let Some(t) = n.pop() {
                writeln!(out, "{}{t}", NOTICE as char)?;
            }
            out.flush()?;
            if fds[0].revents != 0 {
                break;
            }
        }
        line.clear();
        if Read::take(&mut input, LINE).read_line(&mut line)? == 0 {
            break;
        }
        BUSY.fetch_add(1, Ordering::AcqRel);
        let _busy = Busy;
        let ok = if line.trim_end() == TERMINAL {
            session.interactive = true;
            notices = session.listen().ok();
            true
        } else if line.trim_end() == FINISH {
            session.finish(&mut out)?
        } else if let Some(m) = line.strip_prefix(ONLY) {
            session.only = host.module_named(m.trim_end());
            if session.only.is_none() {
                writeln!(out, "% no module {}; `show daemons` lists them", m.trim_end())?;
            }
            session.only.is_some()
        } else if let Some(l) = line.strip_prefix('\t') {
            for c in session.complete(l.trim_end_matches('\n')) {
                writeln!(Plain::new(&mut out), "{c}")?;
            }
            true
        } else if let Some(l) = line.strip_prefix(KEEP) {
            !session.secret(l.trim())
        } else if let Some(l) = line.strip_prefix(LOAD) {
            let (n, name) = l.trim_end_matches('\n').split_once(' ').unwrap_or((l, ""));
            let n = n.parse().map_err(io::Error::other)?;
            let mut text = vec![];
            // A part of it would be another configuration.
            if (Read::take(&mut input, n).read_to_end(&mut text)? as u64) < n {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            session.load(name, String::from_utf8(text), &mut out)?
        } else {
            let ok = session.execute(&line, &mut out)?;
            if let Some(l) = session.local.take() {
                write!(out, "{}{l}", LOCAL as char)?;
            } else if let Some(r) = session.reminder(&line) {
                writeln!(out, "{r}")?;
            }
            ok
        };
        let status = match ok {
            _ if session.closed => LEFT,
            _ if std::mem::take(&mut session.follow) => FOLLOW,
            true => DONE,
            false if session.warning => WARNING,
            false => FAILED,
        };
        writeln!(out, "\0{}{}", status as char, session.prompt())?;
        out.flush()?;
    }
    Ok(())
}
