//! Stand-alone BGP daemon.
//!
//!   frr-bgpd -f bgpd.conf [--socket PATH] [--port N] [--listen ADDR]...
//!   frr-bgpd --socket PATH -c "show bgp summary"      send a command

use frr_bgp::engine::{Engine, Event};
use frr_bgp::session::{self, Options};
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
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut v = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "-f" => file = Some(v()?),
            "--socket" => socket = v()?,
            "--port" | "-p" => opt.port = v()?.parse().map_err(|_| "bad port")?,
            "--listen" | "-l" => listen.push(v()?.parse().map_err(|_| "bad address")?),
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
    let (mut engine, h) = Engine::new(None);
    if let Some(f) = file {
        let text = std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?;
        for w in engine.configure(&text)? {
            eprintln!("{f}: not supported, ignored: {w}");
        }
    }
    let rpki = engine.conf.rpki.clone();
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get()).min(8);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build().map_err(|e| e.to_string())?;
    let sessions = rt.spawn(session::supervise(h.ctl, h.tx.clone(), opt));
    for (i, (host, port)) in rpki.into_iter().enumerate() {
        let tx = h.tx.clone();
        rt.spawn(frr_bgp::rpki::client(i, host, port, move |u| tx.send(Event::Rpki(u)).is_ok()));
    }
    let tx = h.tx.clone();
    rt.spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut t), Ok(mut i)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return };
        tokio::select! { _ = t.recv() => {}, _ = i.recv() => {} }
        let _ = tx.send(Event::Stop);
    });
    let _ = std::fs::remove_file(&socket);
    let l = UnixListener::bind(&socket).map_err(|e| format!("{socket}: {e}"))?;
    let _ = std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o660));
    let tx = h.tx.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let mut line = String::new();
                if s.read_to_string(&mut line).is_err() {
                    return;
                }
                let (reply, rx) = crossbeam_channel::bounded(1);
                let _ = tx.send(Event::Command { line, reply });
                if let Ok(o) = rx.recv() {
                    let _ = s.write_all(o.as_bytes());
                }
            });
        }
    });
    drop(h.tx);
    engine.run();
    let _ = std::fs::remove_file(&socket);
    let _ = rt.block_on(sessions);
    rt.shutdown_background();
    Ok(())
}
