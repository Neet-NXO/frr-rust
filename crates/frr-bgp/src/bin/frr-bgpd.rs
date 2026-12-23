//! BGP alone in a process, for benchmarks and interoperability tests. Normally
//! BGP runs inside the main program, see `frr_bgp::daemon`.
//!
//!   frr-bgpd -f bgpd.conf [--socket PATH] [--port N] [--listen ADDR]...
//!           [--locator NAME,PREFIX,BLOCK,NODE,FUNCTION[,usid]]...
//!   frr-bgpd --socket PATH -c "show bgp summary"      send a command

use frr_bgp::daemon::{self, Bgp};
use frr_bgp::session::Options;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    if let Err(e) = run() {
        eprintln!("frr-bgpd: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut file = None;
    let mut socket = "/run/frr-bgpd.sock".to_string();
    let mut opt = Options::default();
    let mut cmds: Vec<String> = vec![];
    let mut listen = vec![];
    let mut locators = vec![];
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut v = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "-f" => file = Some(v()?),
            "--socket" => socket = v()?,
            "--port" | "-p" => opt.port = v()?.parse().map_err(|_| "bad port")?,
            "--listen" | "-l" => listen.push(v()?.parse().map_err(|_| "bad address")?),
            "--locator" => locators.push(locator(&v()?).ok_or("bad locator")?),
            "-c" => cmds.push(v()?),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if !cmds.is_empty() {
        for c in cmds {
            let mut s = UnixStream::connect(&socket).map_err(|e| format!("{socket}: {e}"))?;
            s.write_all(c.as_bytes()).map_err(|e| e.to_string())?;
            s.shutdown(std::net::Shutdown::Write).map_err(|e| e.to_string())?;
            let mut o = String::new();
            s.read_to_string(&mut o).map_err(|e| e.to_string())?;
            print!("{o}");
        }
        return Ok(());
    }
    if !listen.is_empty() {
        opt.listen = listen;
    }
    let config = match &file {
        Some(f) => std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
        None => String::new(),
    };
    let (bgp, warn) = Bgp::start(daemon::Options { config, sessions: opt, locators, ..Default::default() })?;
    for w in warn {
        eprintln!("not supported, ignored: {w}");
    }
    let stop = bgp.stopper();
    ctrlc(stop);
    let _ = std::fs::remove_file(&socket);
    let l = UnixListener::bind(&socket).map_err(|e| format!("{socket}: {e}"))?;
    let _ = std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o660));
    let send = bgp.commander();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let send = send.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let mut line = String::new();
                if s.read_to_string(&mut line).is_ok() {
                    if let Err(e) = send.run(&line, &mut s) {
                        let _ = writeln!(s, "% {e}");
                    }
                }
            });
        }
    });
    let r = bgp.wait();
    let _ = std::fs::remove_file(&socket);
    r
}

/// NAME,PREFIX, then the lengths of block, node and function, and `usid`.
fn locator(s: &str) -> Option<rib_api::Locator> {
    let f: Vec<&str> = s.split(',').collect();
    let n = |i: usize| f.get(i)?.parse().ok();
    Some(rib_api::Locator {
        name: f.first()?.to_string(),
        prefix: f.get(1)?.parse().ok()?,
        block_len: n(2)?,
        node_len: n(3)?,
        func_len: n(4)?,
        usid: f.get(5) == Some(&"usid"),
    })
}

/// Run `f` once on SIGINT or SIGTERM.
fn ctrlc(f: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut t), Ok(mut i)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return };
            tokio::select! { _ = t.recv() => {}, _ = i.recv() => {} }
            f();
        });
    });
}
