//! The control socket. A request is one line; the answer ends with a NUL byte
//! followed by '0' (success) or '1' and a newline.

use crate::config::Sections;
use crate::rib::{seconds, RouteRow, RouteView, FIB_WRITTEN};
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

/// How long ago, as FRR writes it.
pub fn ago(since: u32) -> String {
    let s = seconds().saturating_sub(since);
    let (w, d, h, m) = (s / 604_800, s / 86_400, s / 3600 % 24, s / 60 % 60);
    match d {
        0 => format!("{h:02}:{m:02}:{:02}", s % 60),
        1..=6 => format!("{d}d{h:02}h{m:02}m"),
        _ => format!("{w:02}w{}d{h:02}h", d % 7),
    }
}

/// One route, with the time after the first next hop.
fn write_text(out: &mut impl Write, r: &RouteRow, v: &RouteView) -> io::Result<()> {
    let p = &v.paths[&r.path];
    // Our own addresses have no time.
    let (code, ago) = if v.local { ('L', String::new()) } else { (code(p.proto), format!(", {}", ago(r.since))) };
    let (first, more) = p.text.split_once('\n').unwrap_or((&p.text, ""));
    write!(out, "{code}{}{} {} [{}/{}]", if r.selected { '>' } else { ' ' }, r.mark, dest(r), p.distance, p.metric)?;
    if let Some(id) = p.group.filter(|_| v.ids) {
        write!(out, " ({id})")?;
    }
    if v.counts {
        let state = match r.mark {
            '*' => " Status: Installed",
            'q' => " Status: Queued",
            'r' => " Status: Failed",
            _ => "",
        };
        return writeln!(out, " NHG ID: {} ECMP/FIB count: {}/{}{state}{ago}", p.group.unwrap_or(0), p.hops.0, if r.mark == '*' { p.hops.1 } else { 0 });
    }
    writeln!(out, "{first}{ago}{}{more}", if more.is_empty() { "" } else { "\n" })?;
    if !v.detail || v.local {
        return Ok(());
    }
    write!(out, "      Known via \"{}\", distance {}, metric {}", p.proto.name(), p.distance, p.metric)?;
    if p.tag != 0 {
        write!(out, ", tag {}", p.tag)?;
    }
    if v.vrf.0 != 0 {
        write!(out, ", vrf {}", v.vrf.1)?;
    }
    writeln!(out, "{}\n      Last update {} ago", if r.selected { ", best" } else { "" }, &ago[2..])?;
    match (r.mark, p.group) {
        ('*', Some(id)) => writeln!(out, "      Installed, next hop group {id}"),
        ('*', None) => writeln!(out, "      Installed"),
        ('q', _) => writeln!(out, "      Not yet written to the kernel"),
        ('r', _) => writeln!(out, "      Refused by the kernel"),
        _ => Ok(()),
    }
}

pub fn write_routes(out: &mut impl Write, all: Vec<RouteView>) -> io::Result<()> {
    let json = all.first().is_some_and(|v| v.json);
    let titled = all.first().is_some_and(|v| v.titled);
    if json && titled {
        write!(out, "{{")?;
    }
    if !json && all.iter().any(|v| !v.rows.is_empty()) {
        writeln!(out, "Codes: K kernel, C connected, S static, B BGP, O OSPF, I IS-IS, F OpenFabric, R RIP, E EIGRP, A Babel, N NHRP, T SR policy, t another table{}", if all[0].local { ", L address of this router" } else { "" })?;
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
            write_text(out, r, &v)?;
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
        v.paths.iter().map(|(i, p)| (*i, (p.text.replace(FIB_WRITTEN, ",\"fib\":true"), p.text.replace(FIB_WRITTEN, "")))).collect();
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
        let p = &v.paths[&r.path];
        write!(out, "{{{vrf},")?;
        if !v.brief {
            write!(out, "\"prefix\":\"{}\",\"prefixLen\":{},", dest(r), r.prefix.len())?;
        }
        let state = match r.mark {
            '*' => ",\"installed\":true",
            'q' => ",\"queued\":true",
            'r' => ",\"failed\":true",
            _ => "",
        };
        let selected = if r.selected { ",\"selected\":true,\"destSelected\":true" } else { "" };
        if v.brief || v.counts {
            write!(out, "\"protocol\":\"{}\",\"distance\":{},\"metric\":{}", p.proto.name(), p.distance, p.metric)?;
            if !v.brief {
                write!(out, ",\"tag\":{},\"ecmpCount\":{},\"fibInstalledCount\":{}", p.tag, p.hops.0, if r.mark == '*' { p.hops.1 } else { 0 })?;
            }
        } else {
            write!(out, "{}", if r.mark == '*' { on } else { off })?;
        }
        write!(out, "{selected}{state}")?;
        if !v.local {
            write!(out, ",\"uptime\":\"{}\"", ago(r.since))?;
        }
        if let Some(id) = p.group {
            write!(out, ",\"nexthopGroupId\":{id}")?;
            if r.mark == '*' {
                write!(out, ",\"installedNexthopGroupId\":{id}")?;
            }
        }
        write!(out, "}}")?;
    }
    writeln!(out, "{}}}", if last.is_some() { "]\n" } else { "" })
}
