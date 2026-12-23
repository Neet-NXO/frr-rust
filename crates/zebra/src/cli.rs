//! The control socket. A request is one line; the answer ends with a NUL byte
//! followed by '0' (success) or '1' and a newline.

use crate::config::Sections;
use crate::rib::RouteView;
use crate::server::{Handle, Reply};
use rib_api::Proto;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

/// Accept connections in background threads.
pub fn listen(path: &Path, h: Handle) -> io::Result<()> {
    // A socket nobody answers on is left over from a crash.
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("another instance answers on {}", path.display())));
    }
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    std::thread::Builder::new().name("cli".into()).spawn(move || {
        for s in l.incoming().flatten() {
            let h = h.clone();
            let _ = std::thread::Builder::new().name("cli-client".into()).spawn(move || drop(serve(s, h)));
        }
    })?;
    Ok(())
}

fn serve(s: UnixStream, h: Handle) -> io::Result<()> {
    let mut out = BufWriter::with_capacity(1 << 16, s.try_clone()?);
    let mut sections = Sections::default();
    for line in BufReader::new(s).lines() {
        let mut ok = true;
        if let Some(c) = sections.command(&line?) {
            match h.command(&c) {
                Reply::Text(Ok(t)) => out.write_all(t.as_bytes())?,
                Reply::Text(Err(e)) => {
                    ok = false;
                    writeln!(out, "% {e}")?;
                }
                Reply::Routes(v) => write_routes(&mut out, v)?,
            }
        }
        out.write_all(if ok { b"\x000\n" } else { b"\x001\n" })?;
        out.flush()?;
    }
    Ok(())
}

fn code(p: Proto) -> char {
    match p {
        Proto::Kernel => 'K',
        Proto::Connected => 'C',
        Proto::Static => 'S',
        Proto::Bgp => 'B',
        Proto::Ospf | Proto::Ospf6 => 'O',
        Proto::Isis => 'I',
        Proto::Rip | Proto::Ripng => 'R',
        Proto::Eigrp => 'E',
        Proto::Babel => 'A',
        Proto::Nhrp => 'N',
        Proto::Ldp => 'L',
        Proto::SrTe => 'T',
    }
}

pub fn write_routes(out: &mut impl Write, mut v: RouteView) -> io::Result<()> {
    if v.rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "Codes: K kernel, C connected, S static, B BGP, O OSPF, I IS-IS, R RIP, E EIGRP, A Babel, N NHRP, T SR policy")?;
    writeln!(out, "       > selected, * installed, q queued, r refused by the kernel\n")?;
    v.rows.sort_by_key(|r| (r.prefix, !r.selected));
    for r in &v.rows {
        let (proto, text) = &v.paths[&r.path];
        writeln!(out, "{}{}{} {}{text}", code(*proto), if r.selected { '>' } else { ' ' }, r.mark, r.prefix)?;
    }
    Ok(())
}
