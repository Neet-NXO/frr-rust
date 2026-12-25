//! The control socket. A request is one line; the answer ends with a NUL byte
//! followed by '0' (success) or '1' and a newline.

use crate::config::Sections;
use crate::rib::{RouteRow, RouteView, FIB_WRITTEN};
use crate::server::{Handle, Reply};
use rib_api::Proto;
use serde_json::Value as Json;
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
        Proto::OpenFabric => 'F',
        Proto::Rip | Proto::Ripng => 'R',
        Proto::Eigrp => 'E',
        Proto::Babel => 'A',
        Proto::Nhrp => 'N',
        Proto::Ldp => 'L',
        Proto::SrTe => 'T',
        Proto::Table => 't',
        Proto::Vrrp | Proto::Bfd | Proto::Mlag | Proto::Pim | Proto::Pim6 => '-',
    }
}

pub fn write_routes(out: &mut impl Write, all: Vec<RouteView>) -> io::Result<()> {
    let json = all.first().is_some_and(|v| v.json);
    let titled = all.first().is_some_and(|v| v.titled);
    if json && titled {
        write!(out, "{{")?;
    }
    if !json && all.iter().any(|v| !v.rows.is_empty()) {
        writeln!(out, "Codes: K kernel, C connected, S static, B BGP, O OSPF, I IS-IS, F OpenFabric, R RIP, E EIGRP, A Babel, N NHRP, T SR policy, t another table")?;
        writeln!(out, "       > selected, * installed, q queued, r refused by the kernel\n")?;
    }
    for (n, mut v) in all.into_iter().enumerate() {
        v.rows.sort_by_key(|r| (r.prefix, r.from, !r.selected));
        let (id, name, table) = &v.vrf;
        if json {
            let vrf = Json::from(name.as_str());
            if titled {
                write!(out, "{}{vrf}:", if n > 0 { "," } else { "" })?;
            }
            write_json(out, &v, &format!("\"vrfId\":{id},\"vrfName\":{vrf},\"table\":{table}"))?;
            continue;
        }
        if titled && !v.rows.is_empty() {
            writeln!(out, "VRF {name} (table {table}):")?;
        }
        for r in &v.rows {
            let (proto, text) = &v.paths[&r.path];
            writeln!(out, "{}{}{} {}{text}", code(*proto), if r.selected { '>' } else { ' ' }, r.mark, dest(r))?;
        }
        if v.hidden > 0 {
            writeln!(out, "\nNot shown: {} made by others (`kernel` instead of a protocol shows them)", v.hidden)?;
        }
    }
    if json && titled {
        writeln!(out, "}}")?;
    }
    Ok(())
}

/// Destination, and source if it matters.
fn dest(r: &RouteRow) -> String {
    r.from.map_or(r.prefix.to_string(), |s| format!("{} from {s}", r.prefix))
}

/// An object of prefixes, each with an array of its routes.
fn write_json(out: &mut impl Write, v: &RouteView, vrf: &str) -> io::Result<()> {
    // As text there are far fewer paths than routes: (installed, not).
    let paths: std::collections::HashMap<u32, (String, String)> =
        v.paths.iter().map(|(i, (_, t))| (*i, (t.replace(FIB_WRITTEN, ",\"fib\":true"), t.replace(FIB_WRITTEN, "")))).collect();
    write!(out, "{{")?;
    let mut last = None;
    for r in &v.rows {
        if last == Some((r.prefix, r.from)) {
            write!(out, ",")?;
        } else {
            write!(out, "{}\n\"{}\":[", if last.is_some() { "]," } else { "" }, dest(r))?;
        }
        last = Some((r.prefix, r.from));
        let (on, off) = &paths[&r.path];
        write!(out, "{{\"prefix\":\"{}\",\"prefixLen\":{},{vrf},", dest(r), r.prefix.len())?;
        let state = match r.mark {
            '*' => ",\"installed\":true",
            'q' => ",\"queued\":true",
            'r' => ",\"failed\":true",
            _ => "",
        };
        let selected = if r.selected { ",\"selected\":true,\"destSelected\":true" } else { "" };
        write!(out, "{}{selected}{state}}}", if r.mark == '*' { on } else { off })?;
    }
    writeln!(out, "{}}}", if last.is_some() { "]\n" } else { "" })
}
