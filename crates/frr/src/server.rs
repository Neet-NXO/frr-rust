//! The socket that `vtysh` connects to.
//!
//! A request is one line. The answer is text, then a NUL byte, `0` (success) or
//! `1`, the new prompt and a newline. A request that begins with a tab asks for
//! completions of what follows it.

use crate::session::Session;
use crate::Host;
use module_api::warn;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;

/// Longest accepted line.
const LINE: u64 = 1 << 20;

/// Claim the socket. Fails if another instance answers on it.
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    let e = |e: io::Error| format!("{}: {e}", path.display());
    if UnixStream::connect(path).is_ok() {
        return Err(format!("another instance answers on {}", path.display()));
    }
    // Left over from a crash.
    let _ = std::fs::remove_file(path);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(e)?;
    }
    // Nobody else may connect in the moment before the mode is set.
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let l = l.map_err(e)?;
    // Whoever may connect may do everything, as with FRR's group `frrvty`.
    let group = unsafe { libc::getgrnam(c"frrvty".as_ptr()) };
    if !group.is_null() {
        let gid = unsafe { (*group).gr_gid };
        if std::os::unix::fs::chown(path, None, Some(gid)).is_ok() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).map_err(e)?;
        }
    }
    Ok(l)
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

fn client(s: UnixStream, host: Arc<Host>) -> io::Result<()> {
    let mut out = BufWriter::with_capacity(1 << 16, s.try_clone()?);
    let mut input = BufReader::new(s);
    let mut session = Session::new(host);
    let mut line = String::new();
    while !session.closed {
        line.clear();
        if io::Read::take(&mut input, LINE).read_line(&mut line)? == 0 {
            break;
        }
        let ok = if let Some(l) = line.strip_prefix('\t') {
            for c in session.complete(l.trim_end_matches('\n')) {
                writeln!(out, "{c}")?;
            }
            true
        } else {
            session.execute(&line, &mut out)?
        };
        // The end of the connection is the answer to `exit`.
        if session.closed {
            break;
        }
        writeln!(out, "\0{}{}", if ok { 0 } else { 1 }, session.prompt())?;
        out.flush()?;
    }
    Ok(())
}
